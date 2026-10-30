package collectors

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

func writeFIMFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func drainFIM(out chan collector.Observation) []collector.Observation {
	var got []collector.Observation
	for {
		select {
		case obs := <-out:
			got = append(got, obs)
		default:
			return got
		}
	}
}

func newFIMForTest(paths []string, dataDir string) *FIMCollector {
	return NewFIMCollector(paths, dataDir, time.Hour, nil)
}

// The first time a watched file is seen, it establishes the baseline silently
// -- a tripwire that alarms on everything the moment it is installed teaches
// nobody to look at it.
func TestFIMFirstSightIsSilent(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})

	if got := drainFIM(out); len(got) != 0 {
		t.Fatalf("first sight emitted %d observations, want 0: %+v", len(got), got)
	}
	entry, ok := baseline[path]
	if !ok {
		t.Fatal("no baseline entry was recorded for the watched file")
	}
	if entry.Hash == "" {
		t.Error("baseline entry has no hash")
	}
}

// An unchanged file, on a later check, is silent too.
func TestFIMUnchangedFileIsSilent(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out) // the silent first sight
	baseline = c.check(ctx, out, baseline)

	if got := drainFIM(out); len(got) != 0 {
		t.Fatalf("an unchanged file emitted %d observations, want 0: %+v", len(got), got)
	}
}

// A changed file is reported exactly once, on the check that finds the
// difference -- not again on the check after, once the baseline has caught up.
func TestFIMChangedFileIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out)

	if err := os.WriteFile(path, []byte("127.0.0.1 attacker.example"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline = c.check(ctx, out, baseline)

	got := drainFIM(out)
	if len(got) != 1 {
		t.Fatalf("got %d observations for one change, want 1: %+v", len(got), got)
	}
	if got[0].Channel != collector.ChannelFIM {
		t.Errorf("channel = %q, want %q", got[0].Channel, collector.ChannelFIM)
	}
	if got[0].Operation != collector.OpIntegrityChanged {
		t.Errorf("operation = %q, want %q", got[0].Operation, collector.OpIntegrityChanged)
	}
	if got[0].Object.Path != path {
		t.Errorf("path = %q, want %q", got[0].Object.Path, path)
	}

	// The check after does not repeat it: the baseline has caught up.
	baseline = c.check(ctx, out, baseline)
	if got := drainFIM(out); len(got) != 0 {
		t.Errorf("the second check after a change emitted %d observations, want 0: %+v", len(got), got)
	}
}

// A deleted file is reported once, as OpIntegrityDeleted, and the report does
// not repeat on every following check.
func TestFIMDeletedFileIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	baseline = c.check(ctx, out, baseline)

	got := drainFIM(out)
	if len(got) != 1 || got[0].Operation != collector.OpIntegrityDeleted {
		t.Fatalf("got %+v, want exactly one integrity_deleted", got)
	}

	baseline = c.check(ctx, out, baseline)
	if got := drainFIM(out); len(got) != 0 {
		t.Errorf("deletion reported again on a later check: %+v", got)
	}
	if !baseline[path].Deleted {
		t.Error("baseline does not remember the file as deleted")
	}
}

// A file deleted and then replaced with different content is still caught --
// the whole reason the last known-good hash is kept rather than discarded on
// deletion.
func TestFIMReplacedAfterDeletionIsCaught(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	baseline = c.check(ctx, out, baseline)
	drainFIM(out) // the deletion

	if err := os.WriteFile(path, []byte("127.0.0.1 attacker.example"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline = c.check(ctx, out, baseline)

	got := drainFIM(out)
	if len(got) != 1 || got[0].Operation != collector.OpIntegrityChanged {
		t.Fatalf("got %+v, want exactly one integrity_changed for the replacement", got)
	}
	if baseline[path].Deleted {
		t.Error("baseline still marks the path deleted after it reappeared")
	}
}

// A file restored to the exact content it had before deletion is silent --
// nothing about it is different from what was already known and accepted.
func TestFIMRestoredIdenticallyIsSilent(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	baseline = c.check(ctx, out, baseline)
	drainFIM(out) // the deletion

	writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost") // byte-identical restore
	baseline = c.check(ctx, out, baseline)

	if got := drainFIM(out); len(got) != 0 {
		t.Errorf("an identical restore emitted %+v, want nothing", got)
	}
	if baseline[path].Deleted {
		t.Error("baseline still marks the path deleted after an identical restore")
	}
}

// A path that has never existed is neither a baseline entry nor a finding --
// a configuration mistake, not something to report on forever.
func TestFIMNeverExistingPathIsInert(t *testing.T) {
	c := newFIMForTest([]string{"/nowhere/does-not-exist"}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})

	if got := drainFIM(out); len(got) != 0 {
		t.Errorf("a path that never existed emitted %+v", got)
	}
	if len(baseline) != 0 {
		t.Errorf("a path that never existed got a baseline entry: %+v", baseline)
	}
}

// A path removed from the configuration keeps its last known state in the
// baseline rather than being silently forgotten -- re-adding it later must
// not look like a fresh, unquestioned first sight of a file that changed
// while nobody was watching it.
func TestFIMPathDroppedFromConfigKeepsItsBaseline(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := newFIMForTest([]string{path}, t.TempDir())
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := c.check(ctx, out, map[string]fimEntry{})
	drainFIM(out)

	// The next check watches a different set of paths entirely -- the
	// caller's c.paths does not include "path" any more.
	other := newFIMForTest([]string{"/nowhere/else"}, t.TempDir())
	baseline = other.check(ctx, out, baseline)

	if _, ok := baseline[path]; !ok {
		t.Error("the dropped path's baseline entry was discarded rather than carried forward")
	}
}

// Baseline persistence round-trips through disk, the way a collector
// restarting after an agent upgrade needs it to.
func TestFIMBaselinePersists(t *testing.T) {
	dataDir := t.TempDir()
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	first := newFIMForTest([]string{path}, dataDir)
	out := make(chan collector.Observation, 10)
	ctx := context.Background()

	baseline := first.check(ctx, out, first.loadBaseline())
	first.saveBaseline(baseline)

	// A change now would be reported by a fresh collector instance sharing
	// the same data directory, if and only if the baseline actually
	// persisted.
	if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}

	second := newFIMForTest([]string{path}, dataDir)
	second.check(ctx, out, second.loadBaseline())

	got := drainFIM(out)
	if len(got) != 1 || got[0].Operation != collector.OpIntegrityChanged {
		t.Fatalf("a fresh collector instance got %+v, want one integrity_changed -- "+
			"the baseline did not survive the restart", got)
	}
}

// Run blocks rather than busy-looping when there is nothing configured to
// watch -- the same shape NewFileCollector's empty-roots case already has.
func TestFIMRunWithNoPathsBlocksUntilCancelled(t *testing.T) {
	c := newFIMForTest(nil, t.TempDir())
	out := make(chan collector.Observation, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, out) }()

	select {
	case <-done:
		t.Fatal("Run returned before ctx was cancelled")
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop within 1s of cancellation")
	}
}

// Run's first check happens immediately, not after the first interval: a
// path added to the configuration today should have a baseline today.
func TestFIMRunChecksImmediately(t *testing.T) {
	dir := t.TempDir()
	path := writeFIMFile(t, dir, "hosts", "127.0.0.1 localhost")

	c := NewFIMCollector([]string{path}, t.TempDir(), time.Hour, nil)
	out := make(chan collector.Observation, 10)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go c.Run(ctx, out)

	deadline := time.After(time.Second)
	for {
		if data, err := os.ReadFile(c.baselinePath); err == nil && len(data) > 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("no baseline was written within a second of starting")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
