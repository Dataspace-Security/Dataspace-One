package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Incremental scanning (PRD Part H, P3 item 4).
//
// A weekly full read of every file is the scan's whole cost, and most of
// the files on a disk did not change since last week. The scanner keeps an
// index of what it saw -- each file's size and modification time, and the
// finding it produced, if any -- and a rescan skips the read of any file
// whose size and modification time still match, re-reporting the finding it
// had (so the server's generation still sees it and does not retire it).
//
// The index is only as good as what classification depended on, so it is
// keyed by a content key: the agent's version (built-in detectors), the
// policy bundle's version (datasets, fingerprints, custom detectors, label
// floors, exclusions), the detector set's ids and the read budgets. When any
// of them changes the whole index is ignored and the next scan reads
// everything. A file edited in place with its timestamp put back would slip
// past a size-and-time check, so every FullRescanEvery-th scan ignores the
// index anyway.
//
// The index is written beside the checkpoint: the scan being built goes to
// discovery-index.next.json (so a scan interrupted by a reboot keeps what it
// already learned) and replaces discovery-index.json when the scan completes.
// A corrupt index is an index of nothing -- one full scan, never a stuck one.

const (
	indexFile     = "discovery-index.json"
	indexNextFile = "discovery-index.next.json"
	// DefaultFullRescanEvery: every fourth scan reads everything (with the
	// weekly interval, a full read a month).
	DefaultFullRescanEvery = 4
	// MaxIndexEntries bounds the index's size on disk and in memory. Files
	// past it are simply read every time.
	MaxIndexEntries = 500000
	// indexSaveEvery bounds how often the in-progress index is written.
	indexSaveEvery = time.Minute
)

// indexEntry is one file as last seen.
type indexEntry struct {
	Size  int64 `json:"s"`
	MTime int64 `json:"m"` // Unix nanoseconds
	// Finding is what the file produced; nil when it was not interesting.
	Finding *protocol.Finding `json:"f,omitempty"`
}

// scanIndex is the index file.
type scanIndex struct {
	// Key is the content key the entries were classified under.
	Key string `json:"k"`
	// Generation is the scan that built it (for the in-progress file).
	Generation string `json:"g"`
	// SinceFull counts completed scans since the last full one.
	SinceFull int                   `json:"n"`
	Entries   map[string]indexEntry `json:"e"`
}

func newIndex(key, generation string, sinceFull int) *scanIndex {
	return &scanIndex{Key: key, Generation: generation, SinceFull: sinceFull, Entries: map[string]indexEntry{}}
}

// contentKey is what classification depended on, hashed.
func (s *Scanner) contentKey() string {
	parts := []string{"v1", s.opt.ContentVersion,
		fmt.Sprintf("max=%d deep=%d", s.opt.MaxFileBytes, s.opt.MaxDeepFileBytes)}
	if s.opt.Bundles != nil {
		if b := s.opt.Bundles.Bundle(); b != nil {
			parts = append(parts, fmt.Sprintf("bundle=%d", b.Version))
		}
	}
	reg := s.detect
	if s.opt.Detectors != nil {
		if r := s.opt.Detectors(); r != nil {
			reg = r
		}
	}
	if reg != nil {
		ids := append([]string(nil), reg.IDs()...)
		sort.Strings(ids)
		parts = append(parts, strings.Join(ids, ","))
	}
	parts = append(parts, strings.Join(s.rules, "|"))
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:16])
}

func (s *Scanner) readIndex(name string) *scanIndex {
	body, err := os.ReadFile(filepath.Join(s.opt.DataDir, name))
	if err != nil {
		return nil
	}
	var x scanIndex
	if json.Unmarshal(body, &x) != nil || x.Entries == nil {
		return nil
	}
	return &x
}

func (s *Scanner) writeIndex(name string, x *scanIndex) {
	if s.opt.DataDir == "" || x == nil {
		return
	}
	body, err := json.Marshal(x)
	if err != nil {
		return
	}
	path := filepath.Join(s.opt.DataDir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		s.opt.Log.Warn("could not write the discovery index", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		s.opt.Log.Warn("could not replace the discovery index", "err", err)
	}
}

// beginIndex prepares a pass: the previous index to skip by (nil for a full
// read) and the index this pass builds (resumed from disk for the same
// generation).
func (s *Scanner) beginIndex(cp *checkpoint) {
	s.prevIdx, s.nextIdx = nil, nil
	if s.opt.FullRescanEvery < 0 || s.opt.DataDir == "" {
		return // incremental scanning off
	}
	key := s.contentKey()
	prev := s.readIndex(indexFile)
	sinceFull := 0
	if prev != nil && prev.Key == key && prev.SinceFull+1 < s.opt.FullRescanEvery {
		s.prevIdx = prev
		sinceFull = prev.SinceFull + 1
	}
	if next := s.readIndex(indexNextFile); next != nil && next.Generation == cp.Generation && next.Key == key {
		s.nextIdx = next
		s.nextIdx.SinceFull = sinceFull
		return
	}
	s.nextIdx = newIndex(key, cp.Generation, sinceFull)
}

// saveIndexProgress writes the index being built, at most once a minute
// unless forced.
func (s *Scanner) saveIndexProgress(force bool) {
	if s.nextIdx == nil {
		return
	}
	now := time.Now()
	if !force && now.Sub(s.lastIndexSave) < indexSaveEvery {
		return
	}
	s.lastIndexSave = now
	s.writeIndex(indexNextFile, s.nextIdx)
}

// finishIndex makes the completed pass's index the one the next pass skips by.
func (s *Scanner) finishIndex() {
	if s.nextIdx == nil {
		return
	}
	s.writeIndex(indexFile, s.nextIdx)
	_ = os.Remove(filepath.Join(s.opt.DataDir, indexNextFile))
	s.prevIdx, s.nextIdx = nil, nil
}

// remember records a file in the index being built.
func (s *Scanner) remember(path string, size int64, mtime time.Time, f *protocol.Finding) {
	if s.nextIdx == nil || len(s.nextIdx.Entries) >= MaxIndexEntries {
		return
	}
	e := indexEntry{Size: size, MTime: mtime.UnixNano()}
	if f != nil {
		c := *f
		e.Finding = &c
	}
	s.nextIdx.Entries[path] = e
}

// unchanged looks a file up in the previous index. ok is true when the file
// can be skipped; f is its earlier finding (nil: nothing to report).
func (s *Scanner) unchanged(path string, size int64, mtime time.Time) (f *protocol.Finding, ok bool) {
	if s.prevIdx == nil {
		return nil, false
	}
	e, found := s.prevIdx.Entries[path]
	if !found || e.Size != size || e.MTime != mtime.UnixNano() {
		return nil, false
	}
	return e.Finding, true
}
