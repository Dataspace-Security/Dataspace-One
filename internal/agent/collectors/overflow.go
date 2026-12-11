package collectors

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DLP-2: a change buffer that overflows is notifications the kernel threw
// away. It used to be a bare continue, so the files written in that window
// were never inspected and nothing anywhere said so. Each overflow is now
// counted -- the heartbeat reports the count as watch_overflows -- and the
// root it happened on is rescanned for files modified since the last read
// that did arrive.

// watchOverflows counts change-buffer overflows across every watched root
// since the agent started.
var watchOverflows atomic.Int64

// WatchOverflows reports how many times a directory watch lost notifications
// to a full buffer since the agent started.
func WatchOverflows() int64 { return watchOverflows.Load() }

// noteOverflow counts one overflow and logs the first and every hundredth, so
// a volume that overflows constantly is a handful of lines, not a flood.
func noteOverflow(root string) {
	n := watchOverflows.Add(1)
	if n == 1 || n%100 == 0 {
		slog.Default().Warn("file watch buffer overflowed; rescanning the root for missed changes",
			"root", root, "overflows", n)
	}
}

// Bounds on one rescan. It runs only after an overflow, on a volume that is
// by definition busy, so it must stop rather than become the load.
const (
	rescanMaxEntries = 50_000
	rescanMaxDepth   = 12
	// rescanSlack widens the window for file systems with coarse timestamps
	// (FAT's two seconds) and for a write that landed just before the read.
	rescanSlack = 2 * time.Second
)

// rescanner runs at most one rescan of a root at a time. An overflow during a
// rescan is folded into one more pass after it, from the earliest missed
// moment, rather than starting walks in parallel.
type rescanner struct {
	mu      sync.Mutex
	running bool
	since   time.Time
}

// request asks for root's files modified since since to be re-reported, by
// run, in the background.
func (r *rescanner) request(since time.Time, run func(since time.Time)) {
	r.mu.Lock()
	if r.since.IsZero() || since.Before(r.since) {
		r.since = since
	}
	if r.running {
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()

	go func() {
		defer func() {
			// A panicking rescan must not leave running set: that root
			// would never be rescanned again.
			if recover() != nil {
				r.mu.Lock()
				r.running = false
				r.mu.Unlock()
			}
		}()
		for {
			r.mu.Lock()
			s := r.since
			if s.IsZero() {
				r.running = false
				r.mu.Unlock()
				return
			}
			r.since = time.Time{}
			r.mu.Unlock()
			run(s)
		}
	}()
}

// rescanSince walks root and calls emit for every non-noise file modified at
// or after since. emit returning false stops the walk.
func rescanSince(ctx context.Context, root string, since time.Time, emit func(path string, size int64) bool) {
	since = since.Add(-rescanSlack)
	entries := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		entries++
		if entries > rescanMaxEntries {
			return fs.SkipAll
		}
		if d.IsDir() {
			if path != root && (isNoise(inRoot(root, path)+string(filepath.Separator)) ||
				strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > rescanMaxDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if isNoise(inRoot(root, path)) || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.ModTime().Before(since) {
			return nil
		}
		if !emit(path, info.Size()) {
			return fs.SkipAll
		}
		return nil
	})
}

// inRoot is path as seen from the watched root, with a leading separator, so
// the noise rules judge only what is below the root. A root the person chose
// that itself sits under a noise directory (a Windows temp folder, a test's
// t.TempDir) would otherwise have every file in it skipped.
func inRoot(root, path string) string {
	rel := strings.TrimPrefix(path, root)
	if rel == "" || (rel[0] != filepath.Separator && rel[0] != '/') {
		rel = string(filepath.Separator) + rel
	}
	return rel
}
