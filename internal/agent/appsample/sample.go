// Package appsample attributes file reads to the programs that send files
// off the machine -- Bluetooth senders, messaging apps, Remote Desktop
// clients and file-transfer clients -- on Windows and macOS, where the agent
// has no kernel hook to hold the open.
//
// # How, and what that means
//
// Every couple of seconds, while a policy names one of those channels, the
// sampler asks the platform which regular files those programs hold open
// (Windows: the system handle table, read by the SYSTEM service; macOS:
// lsof). A document in a person's folders that one of them holds open is
// handed to the decision loop as that channel's observation: classified,
// decided, recorded, and an incident raised when the policy asks.
//
// It is monitoring, not blocking, and the observation says so
// (collector.Observation.MonitorOnly): by the time a sample sees the file,
// the app is already reading it. A Block verdict is recorded as "would have
// blocked". A read that starts and finishes between two samples is not seen
// at all -- a small attachment read in one go can slip through -- which is
// why the support matrix calls these channels "monitor (sampled)" on Windows
// and macOS. Linux decides every open before it happens
// (verdict.StartAppGate) and blocks.
//
// The program table is the Linux gate's own (verdict.SenderOf), so the
// three systems agree on which programs belong to which channel.
package appsample

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// OpenFile is one file a process holds open.
type OpenFile struct {
	PID  int
	Exe  string
	Path string
	// User is the process's account, when the platform could tell.
	User string
	// Remote is set when the process runs in a Remote Desktop session
	// (Windows): its writes to \\tsclient go to the connected client.
	Remote bool
}

// Lister lists the files the wanted processes hold open. want is asked
// about each process's executable path before anything else is read about
// it, so the cost is proportional to the watched programs, not the machine.
type Lister interface {
	OpenFiles(ctx context.Context, want func(exe string, remote bool) bool) ([]OpenFile, error)
}

// runtimeGOOS is the running system; a var so tests can pick another.
var runtimeGOOS = runtime.GOOS

// ErrUnsupported is returned by Platform's lister where there is none.
var ErrUnsupported = errors.New("appsample: no open-file lister on this platform")

// Sampler turns open files into observations.
type Sampler struct {
	List Lister
	// Channels says which channels a policy names now; nil means all.
	Channels func() map[string]bool
	Emit     func(collector.Observation)
	Log      *slog.Logger
	// Interval defaults to 2 s; Forget (how long a pid and path pair is
	// remembered, so a file held open for minutes is one observation)
	// defaults to 10 minutes.
	Interval time.Duration
	Forget   time.Duration
	// GOOS picks the person's-folder rule; defaults to the running system.
	GOOS string
	// Stat defaults to os.Stat; a seam for tests.
	Stat func(string) (os.FileInfo, error)
	Now  func() time.Time

	seen map[seenKey]time.Time
}

type seenKey struct {
	pid  int
	path string
}

// Run samples until ctx ends. A lister that fails outright (ErrUnsupported)
// ends the run with that error.
func (s *Sampler) Run(ctx context.Context) error {
	if s.List == nil {
		return verdict.ErrNoShim
	}
	if s.Interval == 0 {
		s.Interval = 2 * time.Second
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	s.Log.Info("app-channel sampler active: Bluetooth, messaging, RDP and file-transfer reads are recorded, not blocked")
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	failures := 0
	for {
		if err := s.Once(ctx); err != nil {
			if errors.Is(err, ErrUnsupported) {
				return verdict.ErrNoShim
			}
			failures++
			if failures == 1 || failures%100 == 0 {
				s.Log.Warn("could not list the files watched apps hold open", "err", err, "failures", failures)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Once takes one sample and emits an observation for each newly seen file.
func (s *Sampler) Once(ctx context.Context) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	stat := os.Stat
	if s.Stat != nil {
		stat = s.Stat
	}
	goos := s.GOOS
	if goos == "" {
		goos = runtimeGOOS
	}
	if s.seen == nil {
		s.seen = map[seenKey]time.Time{}
	}
	forget := s.Forget
	if forget == 0 {
		forget = 10 * time.Minute
	}
	var enabled map[string]bool
	if s.Channels != nil {
		enabled = s.Channels()
	}
	on := func(ch string) bool { return enabled == nil || enabled[ch] }
	want := func(exe string, remote bool) bool {
		if snd, ok := verdict.SenderOf(exe); ok && on(snd.Channel) {
			return true
		}
		// A shell or copy tool in a Remote Desktop session can write to the
		// client's drives (\\tsclient).
		return remote && on(collector.ChannelRDP) && redirectCopier(exe)
	}
	files, err := s.List.OpenFiles(ctx, want)
	if err != nil {
		return err
	}
	at := now()
	for k, t := range s.seen {
		if at.Sub(t) > forget {
			delete(s.seen, k)
		}
	}
	// Local files each process holds, by base name: the source of a copy to
	// \\tsclient is the local file of the same name.
	locals := map[int]map[string]string{}
	for _, f := range files {
		if !IsClientDrive(f.Path) {
			if locals[f.PID] == nil {
				locals[f.PID] = map[string]string{}
			}
			locals[f.PID][strings.ToLower(baseName(f.Path))] = f.Path
		}
	}
	for _, f := range files {
		obs, ok := s.observe(f, goos, on, stat, locals[f.PID])
		if !ok {
			continue
		}
		k := seenKey{f.PID, strings.ToLower(f.Path)}
		if _, dup := s.seen[k]; dup {
			continue
		}
		s.seen[k] = at
		obs.OccurredAt = at.UTC()
		obs.Source = "appsample"
		s.Emit(obs)
	}
	return nil
}

func (s *Sampler) observe(f OpenFile, goos string, on func(string) bool,
	stat func(string) (os.FileInfo, error), locals map[string]string) (collector.Observation, bool) {
	if IsClientDrive(f.Path) {
		// A copy to the Remote Desktop client's drive, on the host.
		if !f.Remote || !on(collector.ChannelRDP) {
			return collector.Observation{}, false
		}
		src := locals[strings.ToLower(baseName(f.Path))]
		obs := collector.Observation{
			Channel: collector.ChannelRDP, Operation: collector.OpCopy,
			Actor:       collector.Actor{User: f.User, Process: f.Exe},
			Destination: collector.Destination{Kind: "external", Domain: "remote desktop client", Path: f.Path},
			MonitorOnly: true,
		}
		if src != "" {
			if fi, err := stat(src); err == nil && fi.Mode().IsRegular() {
				obs.Object = collector.Object{Path: src, Size: fi.Size()}
			}
		}
		if obs.Object.Path == "" {
			// No local source held open at the sample: record the copy by
			// its name; the bytes are on the client and are not read.
			obs.Object = collector.Object{Path: f.Path}
		}
		return obs, true
	}
	snd, ok := verdict.SenderOf(f.Exe)
	if !ok || !on(snd.Channel) || !PathWatched(goos, f.Path) {
		return collector.Observation{}, false
	}
	fi, err := stat(f.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return collector.Observation{}, false
	}
	req := verdict.AppRequest(snd, f.Path, f.Exe, fi.Size())
	req.User = f.User
	obs := verdict.ObservationOf(req)
	obs.MonitorOnly = true
	return obs, true
}

// redirectCopier is a program that copies files where a person tells it:
// in a Remote Desktop session, its handle on \\tsclient is a copy to the
// client.
func redirectCopier(exe string) bool {
	switch strings.ToLower(strings.TrimSuffix(baseName(exe), ".exe")) {
	case "explorer", "cmd", "powershell", "pwsh", "robocopy", "xcopy", "dllhost":
		return true
	}
	return false
}

// IsClientDrive reports whether path is on a Remote Desktop client's
// redirected drive as the host sees it.
func IsClientDrive(path string) bool {
	p := strings.ToLower(path)
	for _, prefix := range []string{`\\tsclient\`, `\\?\unc\tsclient\`, `\device\rdpdr\`} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// PathWatched reports whether a file is a person's document worth deciding:
// under a home folder, outside the app-data trees and with no hidden
// component, on goos's own path rules.
func PathWatched(goos, path string) bool {
	switch goos {
	case "windows":
		p := strings.ToLower(strings.TrimPrefix(path, `\\?\`))
		if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
			return false
		}
		if !strings.HasPrefix(p[2:], `\users\`) {
			return false
		}
		rest := strings.Split(p[len(`c:\users\`):], `\`)
		if len(rest) < 2 || rest[0] == "public" || rest[0] == "default" || rest[0] == "all users" {
			return false
		}
		for _, part := range rest[1:] {
			if part == "appdata" || strings.HasPrefix(part, ".") || strings.HasPrefix(part, "$") {
				return false
			}
		}
		return true
	case "darwin":
		if !strings.HasPrefix(path, "/Users/") {
			return false
		}
		rest := strings.Split(strings.TrimPrefix(path, "/Users/"), "/")
		if len(rest) < 2 || rest[0] == "Shared" {
			return false
		}
		if rest[1] == "Library" {
			return false
		}
		for _, part := range rest[1:] {
			if strings.HasPrefix(part, ".") {
				return false
			}
		}
		return true
	}
	return false
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
