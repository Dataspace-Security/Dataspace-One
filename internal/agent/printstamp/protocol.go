// Package printstamp is the agent ↔ Windows print-path stamp protocol.
//
// The print collector sees the spooler job, not the page. A print processor
// (deploy/shims/windows/printstamp) that actually overlays MarkPrint's line
// reports success or failure on a named pipe. Until that DLL is built, signed
// and loaded, every stamp stays false — the same honesty MarkPrint already
// enforces.
package printstamp

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

var (
	errBadVersion = errors.New("printstamp: unsupported ack version")
	errNoPrinter  = errors.New("printstamp: printer is required")
)

// PipeName is the Windows named pipe the print processor writes ACKs to.
// Mirrored in deploy/shims/windows/printstamp/dssone_printstamp.h.
const PipeName = `\\.\pipe\dataspace-dlp-printstamp`

// AckVersion is the JSON protocol version on the pipe.
const AckVersion = 1

// Ack is one stamp attempt the print-path plugin reported.
type Ack struct {
	V        int    `json:"v"`
	JobID    uint32 `json:"job_id"`
	Printer  string `json:"printer"`
	Document string `json:"document"`
	User     string `json:"user"`
	Line     string `json:"line"`
	OK       bool   `json:"ok"`
	Detail   string `json:"detail,omitempty"`
}

// ParseAck decodes one pipe line. A wrong version or empty printer is refused.
func ParseAck(line []byte) (Ack, error) {
	var a Ack
	if err := json.Unmarshal(line, &a); err != nil {
		return Ack{}, err
	}
	if a.V != AckVersion {
		return Ack{}, errBadVersion
	}
	a.Printer = strings.TrimSpace(a.Printer)
	a.Document = strings.TrimSpace(a.Document)
	a.User = strings.TrimSpace(a.User)
	a.Line = strings.TrimSpace(a.Line)
	if a.Printer == "" {
		return Ack{}, errNoPrinter
	}
	return a, nil
}

// MatchKey correlates an ACK with a spooler job the collector just saw.
func MatchKey(printer, document, user string) string {
	return strings.ToLower(strings.TrimSpace(printer)) + "\x00" +
		strings.ToLower(strings.TrimSpace(document)) + "\x00" +
		strings.ToLower(strings.TrimSpace(user))
}

// Cache holds recent successful stamps so the print collector can set
// Observation.PrintStamped when it sees the matching job.
// It is safe for concurrent use: listener connections and the collector
// touch it from different goroutines (R2).
type Cache struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]time.Time
}

// NewCache keeps successful stamps for ttl (default 2 minutes).
func NewCache(ttl time.Duration) *Cache {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return &Cache{ttl: ttl, m: map[string]time.Time{}}
}

// Remember records a successful stamp.
func (c *Cache) Remember(printer, document, user string, at time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(at)
	c.m[MatchKey(printer, document, user)] = at
}

// Took is true when a successful stamp for this job was reported recently.
func (c *Cache) Took(printer, document, user string, at time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(at)
	t, ok := c.m[MatchKey(printer, document, user)]
	if !ok {
		return false
	}
	d := at.Sub(t)
	if d < 0 {
		d = -d
	}
	return d <= c.ttl
}

// expire must be called with c.mu held.
func (c *Cache) expire(now time.Time) {
	cutoff := now.Add(-c.ttl)
	for k, t := range c.m {
		if t.Before(cutoff) {
			delete(c.m, k)
		}
	}
}
