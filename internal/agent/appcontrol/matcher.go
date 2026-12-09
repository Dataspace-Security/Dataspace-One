// Package appcontrol stops (or, in audit mode, records) listed applications
// when they start. The list arrives in the signed ops document; matching is
// by the executable's SHA-256, its full path (a glob) or its file name.
// Linux enforces through fanotify exec-permission events; elsewhere Start
// reports that it is unsupported.
package appcontrol

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// MaxHashBytes: a larger executable is matched by path and name only.
const MaxHashBytes = 256 << 20

// Matcher is one compiled rule list.
type Matcher struct {
	Mode   string
	sha    map[string]string // sha256 -> rule id
	names  map[string]string // lower-case name -> rule id
	paths  []protocol.AppRule
	hashes bool
}

// Compile builds a matcher; nil settings (capability off) give nil.
func Compile(s *protocol.AppControlSettings) *Matcher {
	if s == nil || len(s.Rules) == 0 {
		return nil
	}
	m := &Matcher{Mode: s.Mode, sha: map[string]string{}, names: map[string]string{}}
	if m.Mode != protocol.AppControlEnforce {
		m.Mode = protocol.AppControlAudit
	}
	for _, r := range s.Rules {
		switch r.Match {
		case "sha256":
			m.sha[strings.ToLower(r.Value)] = r.ID
			m.hashes = true
		case "name":
			m.names[strings.ToLower(r.Value)] = r.ID
		case "path":
			m.paths = append(m.paths, r)
		}
	}
	return m
}

// Hit is a matched start.
type Hit struct {
	RuleID string
	Match  string
	Path   string
	SHA256 string
	Size   int64
}

// Match decides one executable. open reads its content when a hash rule
// exists (the fanotify event's own descriptor on Linux); it may be nil.
func (m *Matcher) Match(exe string, open func() (io.ReadSeeker, int64, error), cache *HashCache) (Hit, bool) {
	if m == nil || exe == "" {
		return Hit{}, false
	}
	base := strings.ToLower(filepath.Base(exe))
	if id, ok := m.names[base]; ok {
		return Hit{RuleID: id, Match: "name", Path: exe}, true
	}
	for _, r := range m.paths {
		if ok, _ := path.Match(r.Value, exe); ok || r.Value == exe {
			return Hit{RuleID: r.ID, Match: "path", Path: exe}, true
		}
	}
	if !m.hashes || open == nil {
		return Hit{}, false
	}
	sum, size, ok := cache.Sum(exe, open)
	if !ok {
		return Hit{}, false
	}
	if id, hit := m.sha[sum]; hit {
		return Hit{RuleID: id, Match: "sha256", Path: exe, SHA256: sum, Size: size}, true
	}
	return Hit{}, false
}

// HashCache remembers executables' hashes by path, size and modification
// time, so a program started a thousand times is read once.
type HashCache struct {
	mu sync.Mutex
	m  map[string]cached
}

type cached struct {
	size  int64
	mtime time.Time
	sum   string
}

const maxCache = 4096

// Sum hashes through open, or answers from the cache when the file at exe
// has the same size and modification time.
func (c *HashCache) Sum(exe string, open func() (io.ReadSeeker, int64, error)) (string, int64, bool) {
	fi, statErr := os.Stat(exe)
	if c != nil && statErr == nil {
		c.mu.Lock()
		e, ok := c.m[exe]
		c.mu.Unlock()
		if ok && e.size == fi.Size() && e.mtime.Equal(fi.ModTime()) {
			return e.sum, e.size, true
		}
	}
	r, size, err := open()
	if err != nil || size > MaxHashBytes {
		return "", size, false
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", size, false
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(r, MaxHashBytes)); err != nil {
		return "", size, false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if c != nil && statErr == nil {
		c.mu.Lock()
		if c.m == nil || len(c.m) >= maxCache {
			c.m = map[string]cached{}
		}
		c.m[exe] = cached{size: fi.Size(), mtime: fi.ModTime(), sum: sum}
		c.mu.Unlock()
	}
	return sum, size, true
}
