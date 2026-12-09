// Package screenwatch watches for screen captures on Windows and macOS, in
// user mode (PRD 37). Linux has its own fanotify watch
// (internal/agent/screencap_linux.go).
//
// Three things are watched, while a policy names the screenshot channel:
//
//   - Saved captures. The folders the system's and the common tools'
//     captures land in (Windows: Pictures\Screenshots, Videos\Captures and
//     their OneDrive copies; macOS: the screencapture location, the Desktop
//     by default) are checked every two seconds; a new image there is a
//     screenshot observation, read with OCR by the decision loop, and a
//     Block moves it into the quarantine vault. A new screen recording is
//     reported by name (a video is not read).
//   - Capture tools starting: Snipping Tool, the Game Bar, ShareX,
//     Greenshot, Lightshot, Snagit, OBS; macOS screencapture, the
//     Screenshot app and the same third-party tools. Reported, never
//     stopped: a policy without a data condition can raise an incident on
//     it.
//   - macOS only: which apps hold the Screen Recording permission (the
//     system TCC database, kTCCServiceScreenCapture), each reported once
//     when first seen. Needs the agent to have Full Disk Access; without
//     it this part is skipped and logged.
//
// What is not seen: a capture copied only to the clipboard is the session
// helper's (it reports an image appearing on the clipboard, and a Block
// clears it); a capture an app keeps to itself (a screen-share, a remote
// support tool) is not a file and is not seen.
package screenwatch

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// Folder is one place captures land, and whose it is.
type Folder struct {
	Path string
	User string
	// AnyImage: every new image here is a capture (a dedicated folder).
	// Otherwise only a name that says it is one counts (the Desktop).
	AnyImage bool
}

// Proc is a running process.
type Proc struct {
	PID  int
	Exe  string
	User string
}

// Platform is what the watch reads from the system.
type Platform interface {
	Folders() []Folder
	Processes() ([]Proc, error)
	// ScreenRecordingHolders lists the apps allowed to record the screen;
	// an error when the system will not say.
	ScreenRecordingHolders() ([]string, error)
}

// Watch turns what the platform shows into observations.
type Watch struct {
	Platform Platform
	Emit     func(collector.Observation)
	Log      *slog.Logger
	Interval time.Duration
	Now      func() time.Time

	known       map[string]time.Time // capture files already seen
	running     map[int]string       // capture-tool pids already reported
	holders     map[string]bool
	holdersOK   bool
	holdersWarn bool
	primed      bool
}

// Run watches until ctx ends.
func (w *Watch) Run(ctx context.Context) error {
	if w.Interval == 0 {
		w.Interval = 2 * time.Second
	}
	if w.Log == nil {
		w.Log = slog.Default()
	}
	w.Log.Info("screen capture watch active: saved captures are read and can be moved to the vault; capture tools are recorded")
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		w.Once()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (w *Watch) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Once takes one look. The first look only learns what is already there:
// a capture saved before the watch started is not news.
func (w *Watch) Once() {
	if w.known == nil {
		w.known, w.running, w.holders = map[string]time.Time{}, map[int]string{}, map[string]bool{}
	}
	first := !w.primed
	w.primed = true
	w.files(first)
	w.tools(first)
	w.permissions()
}

func (w *Watch) files(first bool) {
	for _, f := range w.Platform.Folders() {
		entries, err := os.ReadDir(f.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(f.Path, e.Name())
			kind := CaptureKind(e.Name(), f.AnyImage)
			if kind == "" {
				continue
			}
			if _, seen := w.known[p]; seen {
				continue
			}
			fi, err := e.Info()
			if err != nil || fi.Size() == 0 {
				continue // still being written: next look
			}
			w.known[p] = fi.ModTime()
			if first {
				continue
			}
			op := "capture"
			if kind == "recording" {
				op = "recording"
			}
			w.Emit(collector.Observation{
				Channel: collector.ChannelScreenshot, Operation: op, OccurredAt: w.now().UTC(),
				Source:      "screenwatch",
				Actor:       collector.Actor{User: f.User, Process: w.toolNow()},
				Object:      collector.Object{Path: p, Size: fi.Size()},
				Destination: collector.Destination{Kind: "internal"},
			})
		}
	}
	if len(w.known) > 20000 {
		cut := w.now().Add(-24 * time.Hour)
		for p, at := range w.known {
			if at.Before(cut) {
				delete(w.known, p)
			}
		}
	}
}

func (w *Watch) logger() *slog.Logger {
	if w.Log == nil {
		return slog.Default()
	}
	return w.Log
}

// toolNow names a capture tool running now, for the saved file's process:
// the file system does not say who wrote it.
func (w *Watch) toolNow() string {
	for _, exe := range w.running {
		return exe
	}
	return ""
}

func (w *Watch) tools(first bool) {
	procs, err := w.Platform.Processes()
	if err != nil {
		return
	}
	alive := map[int]bool{}
	for _, p := range procs {
		if !IsCaptureTool(p.Exe) {
			continue
		}
		alive[p.PID] = true
		if _, seen := w.running[p.PID]; seen {
			continue
		}
		w.running[p.PID] = p.Exe
		if first {
			continue
		}
		w.Emit(collector.Observation{
			Channel: collector.ChannelScreenshot, Operation: "tool_started", OccurredAt: w.now().UTC(),
			Source:      "screenwatch",
			Actor:       collector.Actor{User: p.User, Process: p.Exe},
			Destination: collector.Destination{Kind: "internal"},
			MonitorOnly: true,
		})
	}
	for pid := range w.running {
		if !alive[pid] {
			delete(w.running, pid)
		}
	}
}

// errNotHere is a platform with no permission database to read.
var errNotHere = errors.New("screenwatch: no screen-recording permission list on this system")

func (w *Watch) permissions() {
	holders, err := w.Platform.ScreenRecordingHolders()
	if err != nil {
		if !w.holdersWarn && err != errNotHere {
			w.holdersWarn = true
			w.logger().Info("screen-recording permission holders not read (the agent needs Full Disk Access to read the TCC database)", "err", err)
		}
		return
	}
	for _, h := range holders {
		if w.holders[h] {
			continue
		}
		w.holders[h] = true
		if !w.holdersOK {
			continue // the first successful read only learns who already holds it
		}
		w.Emit(collector.Observation{
			Channel: collector.ChannelScreenshot, Operation: "capture_permission", OccurredAt: w.now().UTC(),
			Source:      "screenwatch",
			Actor:       collector.Actor{Process: h},
			Destination: collector.Destination{Kind: "internal"},
			MonitorOnly: true,
		})
	}
	w.holdersOK = true
}

var imageExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".bmp": true, ".gif": true, ".heic": true, ".tif": true, ".tiff": true, ".webp": true}
var videoExts = map[string]bool{".mp4": true, ".mov": true, ".mkv": true, ".webm": true}

// CaptureKind says whether a file name is a screen capture: "image",
// "recording" or "". In a dedicated folder every image is one; elsewhere
// the name has to say so.
func CaptureKind(name string, anyImage bool) string {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, ".") {
		return ""
	}
	ext := filepath.Ext(n)
	named := false
	for _, s := range []string{"screenshot", "screen shot", "screen recording", "screen_recording", "snip", "capture", "greenshot", "sharex", "lightshot", "cleanshot"} {
		if strings.Contains(n, s) {
			named = true
			break
		}
	}
	switch {
	case imageExts[ext] && (anyImage || named):
		return "image"
	case videoExts[ext] && (anyImage || named):
		return "recording"
	}
	return ""
}

var captureTools = map[string]bool{
	// Windows
	"snippingtool": true, "screenclippinghost": true, "screensketch": true, "gamebar": true,
	"sharex": true, "greenshot": true, "lightshot": true, "snagit32": true, "snagitcapture": true,
	"snagiteditor": true, "obs64": true, "obs32": true, "screenrec": true, "camtasia": true,
	// macOS
	"screencapture": true, "screenshot": true, "screencaptureui": true, "cleanshot x": true,
	"snagit": true, "obs": true, "kap": true, "monosnap": true,
}

// IsCaptureTool reports whether an executable is a screen-capture or
// screen-recording tool.
func IsCaptureTool(exe string) bool {
	if i := strings.LastIndexAny(exe, `/\`); i >= 0 {
		exe = exe[i+1:]
	}
	n := strings.TrimSuffix(strings.ToLower(exe), ".exe")
	return captureTools[n]
}
