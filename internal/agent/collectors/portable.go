//go:build !windows

package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// The non-Windows path. Windows is the M1 target platform and gets the native
// APIs; this exists so the agent core can be built, run, and debugged on a
// developer's machine, and so every symbol resolves on every platform.
//
// The file watcher here polls. That is genuinely worse than
// ReadDirectoryChangesW -- higher latency, more I/O, and it misses a file that
// is created and deleted between scans -- and it is the reason this is a
// development aid rather than a supported configuration.

const (
	pollInterval = 2 * time.Second
	// maxTrackedFiles bounds the scan. Pointing the poller at a large tree
	// should degrade by stopping, not by exhausting memory.
	maxTrackedFiles = 50_000
	maxScanDepth    = 12
)

type fileState struct {
	size    int64
	modTime time.Time
}

// watchDirectory polls a tree and reports changes.
func watchDirectory(ctx context.Context, root string, out chan<- collector.Observation,
	channel string, destination collector.Destination, actor func() collector.Actor) error {

	if _, err := os.Stat(root); err != nil {
		return err
	}

	known := map[string]fileState{}
	// Prime without emitting: everything already on disk at startup is not a
	// change, and reporting it would produce a burst of events every restart.
	scan(root, known, nil)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}

		var changes []collector.Observation
		scan(root, known, func(path string, st fileState, op string) {
			changes = append(changes, collector.Observation{
				Channel:     channel,
				Operation:   op,
				Actor:       actor(),
				Object:      collector.Object{Path: path, Size: st.size},
				Destination: destination,
			})
		})

		for _, obs := range changes {
			if !collector.Emit(ctx, out, obs) {
				return nil
			}
		}
	}
}

// scan walks the tree, updating known state and reporting differences.
func scan(root string, known map[string]fileState, onChange func(string, fileState, string)) {
	seen := make(map[string]struct{}, len(known))
	count := 0

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Unreadable directories are ordinary on a live machine.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if count >= maxTrackedFiles {
			return fs.SkipAll
		}
		if strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > maxScanDepth {
			return fs.SkipDir
		}
		if d.IsDir() {
			if isNoise(path + "/") {
				return fs.SkipDir
			}
			return nil
		}
		if isNoise(path) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		count++

		current := fileState{size: info.Size(), modTime: info.ModTime()}
		seen[path] = struct{}{}

		previous, existed := known[path]
		known[path] = current

		if onChange == nil {
			return nil
		}
		switch {
		case !existed:
			onChange(path, current, collector.OpCreate)
		case previous.size != current.size || !previous.modTime.Equal(current.modTime):
			onChange(path, current, collector.OpModify)
		}
		return nil
	})

	// Forget files that are gone, so the map does not grow without bound and a
	// recreated file is reported as a create rather than being missed.
	for path := range known {
		if _, still := seen[path]; !still {
			delete(known, path)
		}
	}
}

func normalizeRoot(path string) string { return strings.TrimSpace(path) }

// RemovableCollector watches mounted volumes.
//
// On macOS removable media appears under /Volumes, which makes this useful for
// exercising the USB path end to end without Windows. On other platforms it
// idles.
type RemovableCollector struct {
	actor func() collector.Actor
}

func NewRemovableCollector(actor func() collector.Actor) *RemovableCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	return &RemovableCollector{actor: actor}
}

func (c *RemovableCollector) Name() string { return "removable" }

func (c *RemovableCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	const mountRoot = "/Volumes"
	if _, err := os.Stat(mountRoot); err != nil {
		<-ctx.Done()
		return nil
	}

	watched := map[string]context.CancelFunc{}
	defer func() {
		for _, cancel := range watched {
			cancel()
		}
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		entries, err := os.ReadDir(mountRoot)
		if err == nil {
			present := map[string]bool{}

			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				name := e.Name()
				present[name] = true
				if _, already := watched[name]; already {
					continue
				}

				root := filepath.Join(mountRoot, name)
				destination := collector.Destination{Kind: "removable", Volume: name, Path: root,
					Encrypted: volumeEncrypted(root)}

				if !collector.Emit(ctx, out, collector.Observation{
					Channel:     collector.ChannelUSB,
					Operation:   collector.OpMount,
					Actor:       c.actor(),
					Object:      collector.Object{Path: root},
					Destination: destination,
				}) {
					return nil
				}

				watchCtx, cancel := context.WithCancel(ctx)
				watched[name] = cancel
				go func() {
					defer func() { _ = recover() }()
					_ = watchDirectory(watchCtx, root, out, collector.ChannelUSB, destination, c.actor)
				}()
			}

			for name, cancel := range watched {
				if !present[name] {
					cancel()
					delete(watched, name)
				}
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// NetworkShareRoots has no portable equivalent: there is no cross-platform way
// to enumerate mapped network drives.
func NetworkShareRoots() []string { return nil }

// ClipboardCollector idles off Windows. Reading the clipboard needs the
// platform's own API, and a polling stub that returns nothing would only look
// like the feature works.
type ClipboardCollector struct{}

func NewClipboardCollector(func() collector.Actor) *ClipboardCollector { return &ClipboardCollector{} }

func (c *ClipboardCollector) Name() string { return "clipboard" }

func (c *ClipboardCollector) Run(ctx context.Context, _ chan<- collector.Observation) error {
	<-ctx.Done()
	return nil
}

// PrintCollector idles off Windows, for the same reason.
type PrintCollector struct{}

func NewPrintCollector(func() collector.Actor) *PrintCollector { return &PrintCollector{} }

// SetStampCache is a no-op off Windows: there is no print-path stamp plugin.
func (c *PrintCollector) SetStampCache(interface {
	Took(printer, document, user string, at time.Time) bool
}) {
}

func (c *PrintCollector) Name() string { return "print" }

func (c *PrintCollector) Run(ctx context.Context, _ chan<- collector.Observation) error {
	<-ctx.Done()
	return nil
}

// MachineID derives a stable identifier for this machine. The server upserts
// a device on (tenant, machine id), so the id must differ between machines
// and between clones of one image:
//
//   - the OS install id (/etc/machine-id on Linux, kern.uuid on macOS), which
//     survives a rename and an agent reinstall;
//   - the hardware UUID (SMBIOS product_uuid), which a hypervisor gives each
//     VM, so two clones of one template that kept its machine-id still
//     enrol as two devices (PRD 32).
//
// The hostname is only the last resort: two machines both called "ubuntu"
// would otherwise land on one device record and take each other's
// certificates.
func MachineID() (string, error) {
	return machineIDFrom(osInstallID(), hardwareUUID(), hostnameOrEmpty())
}

func hostnameOrEmpty() string {
	h, _ := os.Hostname()
	return h
}

// machineIDFrom combines what the machine reports. Kept apart from the
// readers so the rule is testable.
func machineIDFrom(installID, hwUUID, host string) (string, error) {
	installID = strings.ToLower(strings.TrimSpace(installID))
	hwUUID = normalHardwareUUID(hwUUID)
	switch {
	case installID != "" || hwUUID != "":
		sum := sha256.Sum256([]byte("dataspace-dlp:machine:" + installID + "|" + hwUUID))
		return hex.EncodeToString(sum[:]), nil
	case strings.TrimSpace(host) != "":
		sum := sha256.Sum256([]byte("dataspace-dlp:hostname:" + strings.ToLower(strings.TrimSpace(host))))
		return hex.EncodeToString(sum[:]), nil
	}
	return "", errors.New("collectors: cannot determine a stable machine id")
}

// normalHardwareUUID drops the placeholder UUIDs some firmware reports for
// every board, which would make every such machine the same device.
func normalHardwareUUID(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	switch strings.ReplaceAll(u, "-", "") {
	case "", "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff",
		"03000200040005000006000700080009": // a common unprogrammed AMI default
		return ""
	}
	return u
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// CurrentUser identifies who the agent is running as.
func CurrentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}
