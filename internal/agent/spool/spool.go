// Package spool is the agent's disk-backed event queue.
//
// It exists so that enforcement and reporting are decoupled: the decision loop
// never waits on the network, and a laptop that spends a week off the corporate
// network still delivers everything it saw. See docs/AGENT_PROTOCOL.md §4.
//
// The guarantee (PRD Rule 3 and Part L): at least seven days of events or
// 500 MB, whichever comes first, and nothing lost without a record. Nothing
// here expires an event by age -- an event a month old is delivered like one a
// minute old, and the server accepts events up to 400 days old -- so the only
// limit is size. When the cap is reached the least valuable events go first
// (PriorityLow, then Normal, then High; Critical never), and every event lost
// for any reason is counted in a ledger on disk (ledger.go) that survives
// restarts and is reported on the heartbeat until the server acknowledges it.
package spool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/privdir"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Defaults from docs/AGENT_PROTOCOL.md §4.
const (
	DefaultMaxBytes = 500 << 20
	fileExt         = ".evt"
	tempExt         = ".tmp"
)

// Priority orders what gets discarded when the spool is full. Lower is kept.
//
// The ordering is the point: a block event records that the product stopped
// someone from doing something, and it is the evidence for an incident that may
// already have been shown to a user. Discarding it because a laptop spent three
// weeks offline generating clipboard telemetry would be indefensible.
type Priority int

const (
	PriorityCritical Priority = 0 // block, quarantine -- never dropped
	PriorityHigh     Priority = 1 // warn, justify, approve, encrypt
	PriorityNormal   Priority = 2 // log, allow, with something found in it
	// PriorityLow is pure telemetry: allowed or logged, with no detector
	// match, label, dataset or fingerprint hit. It is the first to go.
	PriorityLow Priority = 3
)

// PriorityOf classifies an event by its verdict, and an allowed or logged one
// by whether anything sensitive was found in it.
func PriorityOf(ev protocol.Event) Priority {
	switch strings.ToLower(ev.Verdict.Action) {
	case "block", "quarantine":
		return PriorityCritical
	case "warn", "justify", "approve", "encrypt":
		return PriorityHigh
	}
	if len(ev.Matches) == 0 && len(ev.Datasets) == 0 && len(ev.Fingerprints) == 0 &&
		ev.Classification.Label == "" {
		return PriorityLow
	}
	return PriorityNormal
}

var (
	ErrFull   = errors.New("spool: full of events that must not be dropped")
	ErrClosed = errors.New("spool: closed")
)

// Cipher protects spooled events at rest.
//
// The spool holds paths, usernames, and detector results for files the customer
// considers their most sensitive. On a stolen laptop it must not be a readable
// index of where that data lives.
type Cipher interface {
	Seal(plaintext []byte) ([]byte, error)
	Open(ciphertext []byte) ([]byte, error)
}

// AESCipher is AES-256-GCM. In production the key comes from the platform key
// store -- DPAPI on Windows, Keychain on macOS -- so it is bound to the machine
// and not readable by copying the spool directory alone.
type AESCipher struct{ aead cipher.AEAD }

func NewAESCipher(key []byte) (*AESCipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("spool: key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AESCipher{aead: aead}, nil
}

func (c *AESCipher) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (c *AESCipher) Open(ciphertext []byte) ([]byte, error) {
	n := c.aead.NonceSize()
	if len(ciphertext) < n {
		return nil, errors.New("spool: entry is truncated")
	}
	return c.aead.Open(nil, ciphertext[:n], ciphertext[n:], nil)
}

// Options configure a spool.
type Options struct {
	Dir      string
	MaxBytes int64
	Cipher   Cipher
	// Now stamps the drop ledger; nil is time.Now.
	Now func() time.Time
}

// Spool is a bounded, encrypted, disk-backed FIFO.
//
// One file per event rather than a segmented log. Events are small and
// individually acknowledged by the server, so per-file storage makes
// acknowledgement a delete and makes a corrupt entry cost exactly one event
// instead of everything after it in a segment.
type Spool struct {
	dir      string
	maxBytes int64
	cipher   Cipher

	now func() time.Time

	mu     sync.Mutex
	bytes  int64
	closed bool
	// drops is every event lost since the last acknowledged report; see
	// ledger.go.
	drops ledger
	// blocked is set when the last append was refused because the spool was
	// full of events that must not be dropped. A later append that fits
	// clears it. Events are never deleted to clear this flag.
	blocked bool
}

// Open prepares a spool directory, recovering whatever is already there.
func Open(opt Options) (*Spool, error) {
	if opt.Dir == "" {
		return nil, errors.New("spool: directory is required")
	}
	if opt.Cipher == nil {
		return nil, errors.New("spool: cipher is required")
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	// 0700: the spool is readable by this service account and nobody else.
	if err := privdir.Ensure(opt.Dir); err != nil {
		return nil, fmt.Errorf("spool: create directory: %w", err)
	}

	if opt.Now == nil {
		opt.Now = time.Now
	}
	s := &Spool{dir: opt.Dir, maxBytes: opt.MaxBytes, cipher: opt.Cipher, now: opt.Now}
	if err := s.recover(); err != nil {
		return nil, err
	}
	s.loadLedger()
	return s, nil
}

// recover discards half-written entries from a crash and totals what remains.
func (s *Spool) recover() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("spool: read directory: %w", err)
	}

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, tempExt) {
			// A write that did not survive to the rename. The event is lost
			// either way; leaving the file would leak disk forever.
			_ = os.Remove(filepath.Join(s.dir, name))
			continue
		}
		if !strings.HasSuffix(name, fileExt) {
			continue
		}
		if info, err := e.Info(); err == nil {
			s.bytes += info.Size()
		}
	}
	return nil
}

// entryName encodes priority and sequence into the filename.
//
// Two orderings are needed and both come from the name alone, with no index to
// keep consistent across crashes: drain order is by sequence, and discard order
// is lowest priority and oldest first.
func entryName(p Priority, seq string) string {
	return fmt.Sprintf("p%d-%s%s", p, seq, fileExt)
}

func parseEntry(name string) (Priority, string, bool) {
	if !strings.HasSuffix(name, fileExt) {
		return 0, "", false
	}
	trimmed := strings.TrimSuffix(name, fileExt)
	if len(trimmed) < 3 || trimmed[0] != 'p' || trimmed[2] != '-' {
		return 0, "", false
	}
	p := Priority(trimmed[1] - '0')
	if p < PriorityCritical || p > PriorityLow {
		return 0, "", false
	}
	return p, trimmed[3:], true
}

// Append writes an event, making room first if the spool is full.
func (s *Spool) Append(ev protocol.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	// Whatever happens below, the ledger is written once at the end.
	defer s.saveLedger()

	priority := PriorityOf(ev)
	body, err := json.Marshal(ev)
	if err != nil {
		s.noteDrop(DropWriteFailed, priority, ev.OccurredAt)
		return fmt.Errorf("spool: encode event: %w", err)
	}
	sealed, err := s.cipher.Seal(body)
	if err != nil {
		s.noteDrop(DropWriteFailed, priority, ev.OccurredAt)
		return fmt.Errorf("spool: seal event: %w", err)
	}

	if err := s.makeRoom(int64(len(sealed)), priority); err != nil {
		if errors.Is(err, ErrFull) {
			s.blocked = true
			s.noteDrop(DropRefused, priority, ev.OccurredAt)
		}
		return err
	}
	s.blocked = false

	// The sequence is the event id, which is a UUIDv7: time-ordered, so
	// lexical filename order is arrival order.
	name := entryName(priority, ev.EventID)
	final := filepath.Join(s.dir, name)
	temp := final + tempExt

	if err := os.WriteFile(temp, sealed, 0o600); err != nil {
		_ = os.Remove(temp)
		s.noteDrop(DropWriteFailed, priority, ev.OccurredAt)
		return fmt.Errorf("spool: write entry: %w", err)
	}
	// Rename is atomic, so a reader never sees a partial entry.
	if err := os.Rename(temp, final); err != nil {
		_ = os.Remove(temp)
		s.noteDrop(DropWriteFailed, priority, ev.OccurredAt)
		return fmt.Errorf("spool: commit entry: %w", err)
	}

	s.bytes += int64(len(sealed))
	return nil
}

// makeRoom discards the lowest-priority, oldest entries until the incoming one
// fits, and refuses to discard anything at or above the incoming priority.
func (s *Spool) makeRoom(incoming int64, priority Priority) error {
	if s.bytes+incoming <= s.maxBytes {
		return nil
	}

	victims, err := s.candidates()
	if err != nil {
		return err
	}
	// Lowest priority first (highest number), oldest first within a priority.
	sort.Slice(victims, func(i, j int) bool {
		if victims[i].priority != victims[j].priority {
			return victims[i].priority > victims[j].priority
		}
		return victims[i].seq < victims[j].seq
	})

	for _, v := range victims {
		if s.bytes+incoming <= s.maxBytes {
			return nil
		}
		// Two rules, and the victims are sorted least-important first, so the
		// first undroppable one means the rest are too.
		//
		//  1. A critical event is never discarded, not even to make room for
		//     another critical event. "Block events are never dropped once
		//     accepted" is a guarantee worth being able to state plainly, and a
		//     spool full of evidence refuses new writes instead.
		//  2. Nothing more important than the arriving event is discarded for
		//     it. Telemetry never displaces a warning.
		//
		// Equal-importance eviction is allowed and is the ordinary case:
		// old telemetry rotates out to make room for new telemetry.
		if v.priority == PriorityCritical || v.priority < priority {
			break
		}
		if err := os.Remove(filepath.Join(s.dir, v.name)); err != nil && !os.IsNotExist(err) {
			continue
		}
		s.bytes -= v.size
		s.noteDrop(DropEvicted, v.priority, eventTime(v.seq))
	}

	if s.bytes+incoming > s.maxBytes {
		return ErrFull
	}
	return nil
}

type candidate struct {
	name     string
	seq      string
	priority Priority
	size     int64
}

func (s *Spool) candidates() ([]candidate, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("spool: read directory: %w", err)
	}

	out := make([]candidate, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p, seq, ok := parseEntry(e.Name())
		if !ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, candidate{e.Name(), seq, p, info.Size()})
	}
	return out, nil
}

// Entry is a spooled event and the handle needed to acknowledge it.
type Entry struct {
	Name  string
	Event protocol.Event
}

// Peek returns up to n events in arrival order without removing them.
//
// Oldest first, regardless of priority: reordering by importance would deliver
// an incident's events out of sequence, and the server's first-seen and
// last-seen timestamps would be wrong.
func (s *Spool) Peek(n int) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if n <= 0 {
		return nil, nil
	}
	defer s.saveLedger()

	candidates, err := s.candidates()
	if err != nil {
		return nil, err
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].seq < candidates[j].seq })

	out := make([]Entry, 0, min(n, len(candidates)))
	for _, c := range candidates {
		if len(out) >= n {
			break
		}
		path := filepath.Join(s.dir, c.name)

		sealed, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("spool: read entry: %w", err)
		}
		body, err := s.cipher.Open(sealed)
		if err != nil {
			// Unreadable: a truncated write, disk corruption, or a key change.
			// Drop it rather than blocking the queue behind it forever.
			_ = os.Remove(path)
			s.bytes -= c.size
			s.noteDrop(DropUnreadable, c.priority, eventTime(c.seq))
			continue
		}

		var ev protocol.Event
		if err := json.Unmarshal(body, &ev); err != nil {
			_ = os.Remove(path)
			s.bytes -= c.size
			s.noteDrop(DropUnreadable, c.priority, eventTime(c.seq))
			continue
		}
		out = append(out, Entry{Name: c.name, Event: ev})
	}
	return out, nil
}

// Ack removes entries the server has accepted or rejected.
//
// Rejected events are removed too: the server has told us it will never take
// them, so retrying forever would wedge the queue behind a permanently
// unacceptable event.
func (s *Spool) Ack(names []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}

	for _, name := range names {
		if _, _, ok := parseEntry(name); !ok {
			continue // never let a caller-supplied name escape the directory
		}
		path := filepath.Join(s.dir, name)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if err := os.Remove(path); err != nil {
			continue
		}
		s.bytes -= info.Size()
	}
	if s.bytes < 0 {
		s.bytes = 0
	}
	return nil
}

// Stats reports depth and size for the heartbeat.
func (s *Spool) Stats() (count int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	candidates, err := s.candidates()
	if err != nil {
		return 0, s.bytes
	}
	return len(candidates), s.bytes
}

// Blocked reports whether the spool refused its last event because nothing
// queued could be dropped. A later event that fits clears it.
func (s *Spool) Blocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blocked
}

// OverflowCount is how many events this spool has discarded since the last
// acknowledged report.
//
// Reported on the heartbeat, so the server learns that this device lost
// telemetry rather than silently having a gap. A gap nobody knows about is the
// worst outcome -- which is what this was for two releases: the counter was
// maintained, a TakeOverflowCount existed to read it, and nothing outside the
// tests ever called it. The endpoint counted exactly what it threw away and
// told no one.
//
// Split from the clear on purpose. The obvious shape -- read and reset in one
// call -- loses the count whenever the report that carries it fails to send,
// which is precisely when a spool is overflowing: the uplink is down. Peek here,
// send, and commit only what was acknowledged.
func (s *Spool) OverflowCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drops.Count
}

// CommitOverflow subtracts a reported count once it has been acknowledged.
//
// Subtracts rather than zeroes, because events can be discarded while the
// report that carried the earlier figure was in flight, and zeroing would drop
// them from the tally with no trace. Clamped at zero so a double-commit cannot
// drive the counter negative and make a later report look like a credit.
//
// A count alone: the agent commits the full report with CommitDrops, which
// also subtracts the breakdown it carried.
func (s *Spool) CommitOverflow(reported int) {
	s.CommitDrops(&protocol.DropReport{Count: reported})
}

func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}
