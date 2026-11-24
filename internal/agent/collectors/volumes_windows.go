//go:build windows

package collectors

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"golang.org/x/sys/windows"
)

// volumePollInterval is how often drive letters are re-enumerated.
//
// Two seconds. A device notification window (WM_DEVICECHANGE) would be
// immediate, but it needs a message pump in a service context and gets us a
// notification a second earlier for a file the user has not finished copying
// yet. Polling a 26-bit mask is free.
const volumePollInterval = 2 * time.Second

// Windows DRIVE_* values from GetDriveType.
const (
	driveUnknown   = 0
	driveNoRootDir = 1
	driveRemovable = 2
	driveFixed     = 3
	driveRemote    = 4
	driveCDROM     = 5
	driveRAMDisk   = 6
)

// Volume is a mounted drive the agent cares about.
type Volume struct {
	Letter string // "E:"
	Root   string // "E:\"
	Kind   string // removable | share | internal
	// Serial is the hardware serial from the USB descriptor when the device
	// reports one, and the volume serial otherwise. The two are not equivalent:
	// see volumeIdentity.
	Serial string
	USBVID string
	USBPID string
	Label  string
}

// enumerateVolumes lists mounted drives and classifies them.
func enumerateVolumes() ([]Volume, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, fmt.Errorf("enumerate volumes: %w", err)
	}

	var out []Volume
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}

		letter := string(rune('A'+i)) + ":"
		root := letter + `\`

		rootPtr, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}

		kind := ""
		switch windows.GetDriveType(rootPtr) {
		case driveRemovable, driveCDROM:
			kind = "removable"
		case driveRemote:
			kind = "share"
		case driveFixed:
			kind = "internal"
		default:
			// Unknown, no root directory, or a RAM disk: nothing worth
			// watching, and GetDriveType on a card reader with no card
			// returns one of these.
			continue
		}

		v := Volume{Letter: letter, Root: root, Kind: kind}
		v.Serial, v.Label = volumeIdentity(root)

		// The device behind the volume, which is what a policy allow-list is
		// actually written against. Only meaningful for removable media, and
		// best effort: a device that reports no identity is still watched.
		if kind == "removable" {
			if id := usbIdentity(letter); id.VID != "" {
				v.USBVID, v.USBPID = id.VID, id.PID
				if id.Serial != "" {
					// Prefer the hardware serial. It survives a reformat and
					// the volume serial does not.
					v.Serial = id.Serial
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// volumeIdentity reads the filesystem serial number and label.
//
// This used to claim it was "what let an admin write a policy about one specific
// approved USB stick". It is weaker than that and the difference matters: the
// volume serial is assigned at format time, so anybody who can right-click a
// stick can change it, and an allow-list built on it alone is one reformat from
// being defeated. The hardware serial in the USB descriptor is the durable one;
// enumerateVolumes prefers it and falls back to this.
func volumeIdentity(root string) (serial, label string) {
	rootPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", ""
	}

	nameBuf := make([]uint16, 261)
	fsBuf := make([]uint16, 261)
	var serialNumber, maxComponentLen, flags uint32

	err = windows.GetVolumeInformation(
		rootPtr,
		&nameBuf[0], uint32(len(nameBuf)),
		&serialNumber,
		&maxComponentLen,
		&flags,
		&fsBuf[0], uint32(len(fsBuf)),
	)
	if err != nil {
		// A drive letter with no media, or one we cannot read. Not an error
		// worth surfacing -- the volume is still worth watching.
		return "", ""
	}

	return fmt.Sprintf("%08X", serialNumber), windows.UTF16ToString(nameBuf)
}

// RemovableCollector watches for removable media and for files written to it.
//
// This is the highest-demand channel in the product by a wide margin, and the
// reason the agent watches volumes at all: a file appearing on a USB stick is
// data leaving the organisation, and it is the one movement an endpoint can see
// that the network never will.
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

// Run reports mounts and watches each removable volume for writes.
func (c *RemovableCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	watched := map[string]context.CancelFunc{}
	defer func() {
		for _, cancel := range watched {
			cancel()
		}
	}()

	ticker := time.NewTicker(volumePollInterval)
	defer ticker.Stop()

	for {
		volumes, err := enumerateVolumes()
		if err == nil {
			present := map[string]bool{}

			for _, v := range volumes {
				if v.Kind != "removable" {
					continue
				}
				present[v.Letter] = true
				if _, already := watched[v.Letter]; already {
					continue
				}

				destination := collector.Destination{
					Kind:   "removable",
					Volume: v.Letter,
					Serial: v.Serial,
					USBVID: v.USBVID,
					USBPID: v.USBPID,
					Path:   v.Root,
					// Asked once, when the volume is first seen, not on every
					// poll: the query starts PowerShell.
					Encrypted: bitLockerEncrypted(v.Letter),
				}

				// The mount itself is an event: an admin wants to know that an
				// unapproved device was attached even if nothing was copied.
				if !collector.Emit(ctx, out, collector.Observation{
					Channel:     collector.ChannelUSB,
					Operation:   collector.OpMount,
					Actor:       c.actor(),
					Object:      collector.Object{Path: v.Root},
					Destination: destination,
				}) {
					return nil
				}

				watchCtx, cancel := context.WithCancel(ctx)
				watched[v.Letter] = cancel

				go func(root string, dest collector.Destination) {
					// A removable volume can be yanked mid-read, which surfaces
					// as an error from the watch loop. That is expected, not a
					// failure worth restarting the agent over.
					_ = watchDirectory(watchCtx, root, out, collector.ChannelUSB, dest, c.actor)
				}(v.Root, destination)
			}

			// Stop watching anything that has been unplugged.
			for letter, cancel := range watched {
				if !present[letter] {
					cancel()
					delete(watched, letter)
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

// NetworkShareRoots returns mapped network drives, which are a separate
// exfiltration channel from removable media and scored differently.
func NetworkShareRoots() []string {
	volumes, err := enumerateVolumes()
	if err != nil {
		return nil
	}
	var out []string
	for _, v := range volumes {
		if v.Kind == "share" {
			out = append(out, v.Root)
		}
	}
	return out
}

// normalizeRoot makes a user-supplied watch path usable with CreateFile.
func normalizeRoot(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return path
	}
	if len(path) == 2 && path[1] == ':' {
		return path + `\`
	}
	return path
}
