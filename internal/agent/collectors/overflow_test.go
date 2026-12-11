package collectors

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

// TestRescanReportsOnlyWhatChangedInTheWindow: DLP-2. After an overflow the
// root is walked for files modified since the last read that arrived; older
// files and noise are not re-reported.
func TestRescanReportsOnlyWhatChangedInTheWindow(t *testing.T) {
	root := t.TempDir()
	write := func(rel string, mod time.Time) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	write("old.docx", now.Add(-time.Hour))
	write("new.docx", now)
	write("sub/new.xlsx", now)
	write("sub/~$lock.docx", now)
	write("node_modules/pkg/new.js", now)

	var got []string
	rescanSince(context.Background(), root, now.Add(-time.Minute), func(path string, _ int64) bool {
		rel, _ := filepath.Rel(root, path)
		got = append(got, filepath.ToSlash(rel))
		return true
	})
	sort.Strings(got)
	want := []string{"new.docx", "sub/new.xlsx"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("rescan reported %v, want %v", got, want)
	}
}

// TestRescannerRunsOneAtATime: overflows during a rescan fold into one more
// pass from the earliest missed moment instead of parallel walks.
func TestRescannerRunsOneAtATime(t *testing.T) {
	var r rescanner
	release := make(chan struct{})
	var mu sync.Mutex
	var runs []time.Time
	done := make(chan struct{}, 4)
	run := func(since time.Time) {
		mu.Lock()
		runs = append(runs, since)
		first := len(runs) == 1
		mu.Unlock()
		if first {
			<-release
		}
		done <- struct{}{}
	}

	t0 := time.Unix(1000, 0)
	r.request(t0, run)
	// Wait for the first run to start, then pile on two more requests.
	for {
		mu.Lock()
		n := len(runs)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	r.request(t0.Add(20*time.Second), run)
	r.request(t0.Add(10*time.Second), run)
	close(release)
	<-done
	<-done

	select {
	case <-done:
		t.Fatal("a third rescan ran; the queued requests should have folded into one")
	case <-time.After(50 * time.Millisecond):
	}
	mu.Lock()
	defer mu.Unlock()
	if len(runs) != 2 || !runs[1].Equal(t0.Add(10*time.Second)) {
		t.Fatalf("runs = %v, want a second pass from the earliest queued moment", runs)
	}
}

func TestNoteOverflowCounts(t *testing.T) {
	before := WatchOverflows()
	noteOverflow("/x")
	if WatchOverflows() != before+1 {
		t.Fatal("an overflow was not counted")
	}
}

// TestRescannerRecoversFromAPanic: a rescan that panics does not leave the
// root marked running, so the next overflow rescans it.
func TestRescannerRecoversFromAPanic(t *testing.T) {
	var r rescanner
	ran := make(chan time.Time, 2)
	r.request(time.Unix(1000, 0), func(time.Time) { panic("walk failed") })
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.mu.Lock()
		running := r.running
		r.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still marked running after the rescan panicked")
		}
		time.Sleep(time.Millisecond)
	}
	r.request(time.Unix(2000, 0), func(s time.Time) { ran <- s })
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("the root was never rescanned after a panic")
	}
}

// A watched root that itself sits under a noise directory (a Windows temp
// folder, which is where t.TempDir lives on a runner) still has its files
// reported: noise is judged below the root, not above it.
func TestRescanJudgesNoiseBelowTheRootOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "AppData", "Local", "Temp", "watched")
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"a.docx", "node_modules/b.docx"} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	rescanSince(context.Background(), root, time.Now().Add(-time.Minute), func(path string, _ int64) bool {
		rel, _ := filepath.Rel(root, path)
		got = append(got, filepath.ToSlash(rel))
		return true
	})
	if len(got) != 1 || got[0] != "a.docx" {
		t.Fatalf("rescan reported %v, want [a.docx]", got)
	}
}
