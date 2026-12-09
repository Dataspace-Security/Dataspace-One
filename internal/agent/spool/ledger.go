package spool

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The drop ledger: every event this spool loses, counted and kept until the
// server has acknowledged hearing about it (PRD Rule 3: never lose data
// silently).
//
// It used to be one in-memory counter. That told the server about events
// evicted to make room -- once the heartbeat carrying it was acknowledged --
// but a restart between the eviction and the report zeroed it, and a laptop
// whose spool overflows is exactly one whose uplink is down, so restarts in
// that window are the ordinary case, not the odd one. The count is now a file
// beside the queue, written whenever it changes, and the report says what was
// lost (why, how important, and over what span of time), not only how many.
//
// It holds counts and times only: no paths, users or detector results, which
// is why it is not sealed like the entries are.

const ledgerFile = "dropped.json"

// Reasons an event is lost.
const (
	// DropEvicted: discarded to make room for a newer event of equal or
	// greater importance once the spool reached its size cap.
	DropEvicted = "evicted"
	// DropRefused: refused on arrival because the spool was full of events
	// that must not be discarded.
	DropRefused = "refused"
	// DropUnreadable: a queued entry that could no longer be decrypted or
	// decoded (a torn write, disk corruption, a lost key).
	DropUnreadable = "unreadable"
	// DropWriteFailed: could not be written at all (disk full, permissions).
	DropWriteFailed = "write_failed"
)

// priorityNames label the by-priority counts the server stores.
var priorityNames = map[Priority]string{
	PriorityCritical: "critical",
	PriorityHigh:     "high",
	PriorityNormal:   "normal",
	PriorityLow:      "low",
}

type ledger struct {
	Count      int            `json:"count"`
	ByReason   map[string]int `json:"by_reason,omitempty"`
	ByPriority map[string]int `json:"by_priority,omitempty"`
	OldestAt   time.Time      `json:"oldest_at,omitzero"`
	NewestAt   time.Time      `json:"newest_at,omitzero"`
	Since      time.Time      `json:"since,omitzero"`
	// Total is every event this spool has ever lost, for local diagnosis;
	// it is never reset by a report.
	Total int64 `json:"total"`

	dirty bool
}

func (s *Spool) loadLedger() {
	b, err := os.ReadFile(filepath.Join(s.dir, ledgerFile))
	if err != nil {
		return
	}
	var l ledger
	if json.Unmarshal(b, &l) == nil && l.Count >= 0 {
		s.drops = l
	}
}

// noteDrop records one lost event. at is when the event happened (zero when
// unknown). The caller holds s.mu and calls saveLedger once its operation is
// done, so an eviction of a thousand entries is one write, not a thousand.
func (s *Spool) noteDrop(reason string, p Priority, at time.Time) {
	l := &s.drops
	if l.ByReason == nil {
		l.ByReason = map[string]int{}
	}
	if l.ByPriority == nil {
		l.ByPriority = map[string]int{}
	}
	if l.Count == 0 {
		l.Since = s.now().UTC()
	}
	l.Count++
	l.Total++
	l.ByReason[reason]++
	l.ByPriority[priorityNames[p]]++
	if !at.IsZero() {
		at = at.UTC()
		if l.OldestAt.IsZero() || at.Before(l.OldestAt) {
			l.OldestAt = at
		}
		if at.After(l.NewestAt) {
			l.NewestAt = at
		}
	}
	l.dirty = true
}

// saveLedger writes the ledger if it changed. A write that fails keeps the
// ledger dirty in memory and is tried again after the next operation; the
// count is still reported from memory meanwhile.
func (s *Spool) saveLedger() {
	if !s.drops.dirty {
		return
	}
	b, err := json.Marshal(s.drops)
	if err != nil {
		return
	}
	path := filepath.Join(s.dir, ledgerFile)
	tmp := path + tempExt
	if os.WriteFile(tmp, b, 0o600) != nil {
		_ = os.Remove(tmp)
		return
	}
	if os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
		return
	}
	s.drops.dirty = false
}

// DropReport is what this spool has lost since the last acknowledged report,
// or nil when it has lost nothing. The heartbeat carries it; once the
// heartbeat is acknowledged, CommitDrops subtracts exactly what it carried.
func (s *Spool) DropReport() *protocol.DropReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.drops
	if l.Count <= 0 {
		return nil
	}
	r := &protocol.DropReport{
		Count: l.Count, OldestAt: l.OldestAt, NewestAt: l.NewestAt, Since: l.Since,
		ByReason: map[string]int{}, ByPriority: map[string]int{},
	}
	for k, v := range l.ByReason {
		r.ByReason[k] = v
	}
	for k, v := range l.ByPriority {
		r.ByPriority[k] = v
	}
	return r
}

// CommitDrops subtracts a report the server has acknowledged.
//
// Subtracts rather than clears, because events can be lost while the report
// that carried the earlier figure was in flight, and clearing would drop them
// with no trace. Clamped at zero so a double commit cannot make a later report
// look like a credit. When everything reported is committed the ledger starts
// a fresh window.
func (s *Spool) CommitDrops(r *protocol.DropReport) {
	if r == nil || r.Count <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &s.drops
	if l.Count <= 0 {
		return // already committed: a second acknowledgement of one report
	}
	l.Count -= r.Count
	subtract := func(m map[string]int, by map[string]int) {
		for k, v := range by {
			if _, ok := m[k]; !ok {
				continue
			}
			if m[k] -= v; m[k] <= 0 {
				delete(m, k)
			}
		}
	}
	subtract(l.ByReason, r.ByReason)
	subtract(l.ByPriority, r.ByPriority)
	if l.Count <= 0 {
		total := l.Total
		*l = ledger{Total: total}
	}
	l.dirty = true
	s.saveLedger()
}

// eventTime is when the event named by a spool entry happened, read from its
// id: event ids are UUIDv7, whose first 48 bits are Unix milliseconds. Zero
// when the id is not one.
func eventTime(seq string) time.Time {
	h := strings.ReplaceAll(seq, "-", "")
	if len(h) != 32 || h[12] != '7' {
		return time.Time{}
	}
	b, err := hex.DecodeString(h[:12])
	if err != nil {
		return time.Time{}
	}
	var ms int64
	for _, c := range b {
		ms = ms<<8 | int64(c)
	}
	return time.UnixMilli(ms).UTC()
}
