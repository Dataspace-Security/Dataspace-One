package isolation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// A reader polling for the request or result file must see either nothing
// or the whole file. TestReleaseRequestFile failed in CI because the
// command line's plain WriteFile was read half-way through.
func TestAReaderNeverSeesAHalfWrittenReleaseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ReleaseRequestFile)
	// Large enough that a non-atomic write is caught mid-way.
	full := bytes.Repeat([]byte("x"), 256<<10)

	var stop atomic.Bool
	var torn atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			raw, err := os.ReadFile(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err == nil && len(raw) != len(full) {
				torn.Add(1)
			}
		}
	}()
	for i := 0; i < 200; i++ {
		if err := writeReplace(path, full); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(path)
	}
	stop.Store(true)
	wg.Wait()
	if n := torn.Load(); n > 0 {
		t.Fatalf("a reader saw a half-written file %d times", n)
	}
}

func TestWriteReplaceLeavesOnlyTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ReleaseResultFile)
	if err := writeReplace(path, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	// It replaces an answer already there.
	if err := writeReplace(path, []byte(`{"ok":false}`)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != `{"ok":false}` {
		t.Fatalf("got %q %v", got, err)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v: the release files are for administrators only", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("left %d entries, want only the result file", len(entries))
	}
}
