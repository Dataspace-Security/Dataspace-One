//go:build unix

package quietfim

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// within fails the test if fn has not returned after d: what a FIFO did to
// the monitor was never return.
func within(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("blocked")
	}
}

func TestOpenRegularRefusesFIFOsAndSymlinksWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	reg := filepath.Join(dir, "ledger.csv")
	if err := os.WriteFile(reg, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	within(t, 2*time.Second, func() {
		if _, err := OpenRegular(fifo); !errors.Is(err, errNotRegular) {
			t.Errorf("fifo: %v, want errNotRegular", err)
		}
	})
	if _, err := OpenRegular(link); err == nil {
		t.Error("a symlink was followed")
	}
	f, err := OpenRegular(reg)
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	f.Close()
}

// M7: a FIFO created in a scan_sensitive watch, and a regular file swapped
// for one after it was listed, never hang a check; the monitor stays usable.
func TestAFIFOInAScannedWatchDoesNotHangTheMonitor(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: fixedStart}
	scan := func(p string) []protocol.MatchSummary {
		f, err := OpenRegular(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		return []protocol.MatchSummary{{Detector: "pan", Count: 1}}
	}
	m := New(Options{
		Now: c.now, Log: quiet, GOOS: "linux", Markers: []string{},
		Owner: func(fs.FileInfo) string { return "x" }, Scan: scan,
	})
	rules := []protocol.FIMWatch{{Path: dir, ScanSensitive: true}}
	w := []Watch{{Path: dir, Dir: true, Category: CatCustom}}
	m.CheckWith(w, rules) // baseline

	c.t = c.t.Add(15 * time.Minute)
	if err := syscall.Mkfifo(filepath.Join(dir, "drop"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	within(t, 3*time.Second, func() { m.CheckWith(w, rules) })
	within(t, time.Second, func() { _ = m.Groups() })
}
