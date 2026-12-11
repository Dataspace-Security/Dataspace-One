// Package activitylog is the device's own copy of its full activity log
// (docs/design/ACTIVITY_LOG.md): every observation the decision loop
// evaluated, kept for a year on the endpoint, and the queue the upload to the
// control plane's archive reads from.
//
// # Layout
//
// One file per UTC day, <dir>/YYYY-MM-DD.log, made of frames. A frame is a
// 4-byte big-endian length followed by that many bytes: a gzip-compressed
// block of newline-delimited JSON records, sealed with the agent's at-rest key
// (the spool's, so the files are no more readable than the spool is). Records
// are buffered and written as one frame per Flush, so compression works on a
// block rather than a line and a frame is never half-written: a crash loses at
// most the unflushed buffer, and a torn final frame is detected by its length
// and ignored.
//
// <dir>/state.json holds the upload cursor (a day and a byte offset at a frame
// boundary), the days whose receipts the server has acknowledged, and the
// digest of the last receipt, which the next one chains to.
//
// # What it never holds
//
// Only protocol.Activity, which has no field for content, matched values or
// evidence. Nothing about a monitoring-scope exclusion is written here either:
// the caller does not hand those over.
//
// # Deletion
//
// A day is deleted when it is older than the retention and both conditions
// hold: every record in it has been uploaded, and the server has acknowledged
// its receipt. The size cap is the only exception: when the store is over it,
// the oldest days go first whatever their state, and each such day is counted
// in DaysEvicted so the loss is reported rather than silent.
package activitylog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Cipher seals and opens frames. spool.AESCipher satisfies it.
type Cipher interface {
	Seal(plaintext []byte) ([]byte, error)
	Open(ciphertext []byte) ([]byte, error)
}

// Defaults.
const (
	DefaultRetentionDays = 365
	DefaultMaxBytes      = 1 << 30
	// FlushRecords and FlushAge bound the in-memory buffer: a frame is
	// written when either is reached (Due), and always on Flush and Close.
	FlushRecords = 256
	FlushAge     = time.Minute

	fileExt   = ".log"
	stateFile = "state.json"
	dayLayout = "2006-01-02"
	// maxFrame bounds one frame, so a corrupt length cannot make a read
	// allocate gigabytes.
	maxFrame = 64 << 20
)

// Options configure a Store.
type Options struct {
	Dir    string
	Cipher Cipher
	// RetentionDays is how long a day is kept; DefaultRetentionDays when
	// zero or less.
	RetentionDays int
	// MaxBytes caps the files on disk; DefaultMaxBytes when zero or less.
	MaxBytes int64
	// Now is the clock, time.Now when nil.
	Now func() time.Time
}

// Cursor is a position in the log: a day and a byte offset at a frame
// boundary in that day's file.
type Cursor struct {
	Day    string `json:"day"`
	Offset int64  `json:"offset"`
}

func (c Cursor) before(o Cursor) bool {
	if c.Day != o.Day {
		return c.Day < o.Day
	}
	return c.Offset < o.Offset
}

type state struct {
	Uploaded      Cursor   `json:"uploaded"`
	Receipted     []string `json:"receipted,omitempty"`
	LastReceipt   string   `json:"last_receipt,omitempty"`
	LastReceiptOn string   `json:"last_receipt_day,omitempty"`
}

// Store is the local activity log. Safe for concurrent use.
type Store struct {
	dir       string
	cipher    Cipher
	retention int
	maxBytes  int64
	now       func() time.Time

	mu       sync.Mutex
	buf      []protocol.Activity
	bufSince time.Time
	st       state
	evicted  int64
	pending  int64
}

// Open opens (creating if needed) the store in opt.Dir.
func Open(opt Options) (*Store, error) {
	if opt.Dir == "" {
		return nil, errors.New("activitylog: no directory")
	}
	if opt.Cipher == nil {
		return nil, errors.New("activitylog: no cipher: the log is never written in the clear")
	}
	if opt.RetentionDays <= 0 {
		opt.RetentionDays = DefaultRetentionDays
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("activitylog: %w", err)
	}
	s := &Store{dir: opt.Dir, cipher: opt.Cipher, retention: opt.RetentionDays,
		maxBytes: opt.MaxBytes, now: opt.Now}
	if b, err := os.ReadFile(filepath.Join(opt.Dir, stateFile)); err == nil {
		if json.Unmarshal(b, &s.st) != nil {
			// A state file that does not parse is treated as no state: the
			// worst outcome is records uploaded twice, which the server
			// tolerates (activity ids are unique), never records skipped.
			s.st = state{}
		}
	}
	s.pending = s.countPendingLocked()
	return s, nil
}

// Append buffers one record. It is written to disk by the next Flush.
func (s *Store) Append(a protocol.Activity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		s.bufSince = s.now()
	}
	s.buf = append(s.buf, a)
	s.pending++
}

// Due reports whether the buffer should be flushed now.
func (s *Store) Due() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buf) >= FlushRecords || (len(s.buf) > 0 && s.now().Sub(s.bufSince) >= FlushAge)
}

// Flush writes the buffer as one frame per UTC day it spans.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

func (s *Store) flushLocked() error {
	if len(s.buf) == 0 {
		return nil
	}
	byDay := map[string][]protocol.Activity{}
	var days []string
	today := dayOf(s.now(), s.now())
	for _, a := range s.buf {
		d := dayOf(a.OccurredAt, s.now())
		// A receipt is a statement about a closed day and must stay true. A
		// record that arrives for a day already receipted (one buffered across
		// midnight, or stamped by a clock that was behind) is written to
		// today's file instead; it keeps its own occurred_at.
		if d < today && (d <= s.st.LastReceiptOn || d < s.st.Uploaded.Day) {
			d = today
		}
		if _, ok := byDay[d]; !ok {
			days = append(days, d)
		}
		byDay[d] = append(byDay[d], a)
	}
	sort.Strings(days)
	for _, d := range days {
		if err := s.writeFrame(d, byDay[d]); err != nil {
			// Keep the buffer: the next Flush tries again.
			return err
		}
	}
	s.buf = nil
	return nil
}

func (s *Store) writeFrame(day string, recs []protocol.Activity) error {
	var raw bytes.Buffer
	zw := gzip.NewWriter(&raw)
	enc := json.NewEncoder(zw)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return fmt.Errorf("activitylog: encode: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	sealed, err := s.cipher.Seal(raw.Bytes())
	if err != nil {
		return fmt.Errorf("activitylog: seal: %w", err)
	}
	f, err := os.OpenFile(s.path(day), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("activitylog: %w", err)
	}
	frame := make([]byte, 4+len(sealed))
	binary.BigEndian.PutUint32(frame, uint32(len(sealed)))
	copy(frame[4:], sealed)
	if _, err := f.Write(frame); err != nil {
		_ = f.Close()
		return fmt.Errorf("activitylog: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Pending returns up to max records not yet acknowledged, whole frames only,
// oldest first, and the cursor to commit once the server has acknowledged
// them. Unflushed records are not included: Flush first.
func (s *Store) Pending(max int) ([]protocol.Activity, Cursor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.st.Uploaded
	var out []protocol.Activity
	for _, day := range s.daysLocked() {
		if day < cur.Day {
			continue
		}
		off := int64(0)
		if day == cur.Day {
			off = cur.Offset
		}
		err := s.readFrames(day, off, func(recs []protocol.Activity, end int64) bool {
			if len(out) > 0 && len(out)+len(recs) > max {
				return false
			}
			out = append(out, recs...)
			cur = Cursor{Day: day, Offset: end}
			return len(out) < max
		})
		if err != nil {
			return nil, Cursor{}, err
		}
		if len(out) >= max {
			break
		}
	}
	return out, cur, nil
}

// Commit records that everything up to c has been acknowledged.
func (s *Store) Commit(c Cursor, n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.st.Uploaded.before(c) {
		return nil
	}
	s.st.Uploaded = c
	s.pending -= int64(n)
	if s.pending < 0 {
		s.pending = 0
	}
	return s.saveLocked()
}

// Receipts returns receipts for completed days (before today, UTC) that are
// fully uploaded and not yet acknowledged, oldest first, chained.
func (s *Store) Receipts() ([]protocol.ActivityReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := dayOf(s.now(), s.now())
	done := map[string]bool{}
	for _, d := range s.st.Receipted {
		done[d] = true
	}
	prev := s.st.LastReceipt
	var out []protocol.ActivityReceipt
	for _, day := range s.daysLocked() {
		if day >= today || done[day] {
			continue
		}
		// Only a day whose every record has been uploaded: the server can
		// then hold the receipt against the archive.
		if !(day < s.st.Uploaded.Day || (day == s.st.Uploaded.Day && s.st.Uploaded.Offset >= s.sizeOf(day))) {
			break
		}
		var recs []protocol.Activity
		if err := s.readFrames(day, 0, func(r []protocol.Activity, _ int64) bool {
			recs = append(recs, r...)
			return true
		}); err != nil {
			return nil, err
		}
		n, sum, err := protocol.ActivityDigest(recs)
		if err != nil {
			return nil, err
		}
		out = append(out, protocol.ActivityReceipt{Day: day, Count: n, SHA256: sum, PrevSHA256: prev})
		prev = sum
	}
	return out, nil
}

// CommitReceipts records the days the server acknowledged. rs are the
// receipts that were sent, in order, so the chain head moves to the last
// acknowledged one.
func (s *Store) CommitReceipts(rs []protocol.ActivityReceipt, acked []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok := map[string]bool{}
	for _, d := range acked {
		ok[d] = true
	}
	changed := false
	for _, r := range rs {
		if !ok[r.Day] {
			break // keep the chain unbroken: a gap is resent from here
		}
		s.st.Receipted = append(s.st.Receipted, r.Day)
		s.st.LastReceipt, s.st.LastReceiptOn = r.SHA256, r.Day
		changed = true
	}
	if !changed {
		return nil
	}
	sort.Strings(s.st.Receipted)
	return s.saveLocked()
}

// Prune deletes days past retention that are uploaded and receipted, then
// enforces the size cap, oldest first.
func (s *Store) Prune() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := dayOf(s.now().AddDate(0, 0, -s.retention), s.now())
	receipted := map[string]bool{}
	for _, d := range s.st.Receipted {
		receipted[d] = true
	}
	days := s.daysLocked()
	var total int64
	for _, d := range days {
		total += s.sizeOf(d)
	}
	for _, d := range days {
		if d < cutoff && receipted[d] && d < s.st.Uploaded.Day {
			total -= s.sizeOf(d)
			s.removeLocked(d)
		}
	}
	today := dayOf(s.now(), s.now())
	for _, d := range s.daysLocked() {
		if total <= s.maxBytes || d == today {
			break
		}
		total -= s.sizeOf(d)
		if !receipted[d] {
			s.evicted++
		}
		s.removeLocked(d)
	}
	s.pending = s.countPendingLocked()
	return s.saveLocked()
}

func (s *Store) removeLocked(day string) {
	_ = os.Remove(s.path(day))
	kept := s.st.Receipted[:0]
	for _, d := range s.st.Receipted {
		if d != day {
			kept = append(kept, d)
		}
	}
	s.st.Receipted = kept
	if s.st.Uploaded.Day <= day {
		// The cursor pointed into, or before, a day that is gone: the next
		// day starts at its beginning.
		s.st.Uploaded = Cursor{Day: day + "~"}
	}
}

// State is what the heartbeat reports.
func (s *Store) State() protocol.ActivityLogState {
	s.mu.Lock()
	defer s.mu.Unlock()
	days := s.daysLocked()
	st := protocol.ActivityLogState{Days: len(days), Pending: s.pending, DaysEvicted: s.evicted}
	for _, d := range days {
		st.Bytes += s.sizeOf(d)
	}
	if len(days) > 0 {
		st.OldestDay = days[0]
	}
	return st
}

// Close flushes the buffer.
func (s *Store) Close() error { return s.Flush() }

// --- internals --------------------------------------------------------------

func (s *Store) path(day string) string { return filepath.Join(s.dir, day+fileExt) }

func (s *Store) sizeOf(day string) int64 {
	fi, err := os.Stat(s.path(day))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// daysLocked lists the day files present, oldest first. A name that is not a
// day is ignored: the store never acts on a file it did not write.
func (s *Store) daysLocked() []string {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, fileExt) {
			continue
		}
		day := strings.TrimSuffix(name, fileExt)
		if _, err := time.Parse(dayLayout, day); err != nil {
			continue
		}
		out = append(out, day)
	}
	sort.Strings(out)
	return out
}

// readFrames calls fn with each frame's records from offset on, and the
// offset just past that frame. fn returns false to stop. A torn or corrupt
// tail ends the day quietly: everything before it is still served.
func (s *Store) readFrames(day string, offset int64, fn func([]protocol.Activity, int64) bool) error {
	f, err := os.Open(s.path(day))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(f)
	pos := offset
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxFrame {
			return nil
		}
		sealed := make([]byte, n)
		if _, err := io.ReadFull(r, sealed); err != nil {
			return nil
		}
		pos += 4 + int64(n)
		recs, err := s.decode(sealed)
		if err != nil {
			return nil
		}
		if !fn(recs, pos) {
			return nil
		}
	}
}

func (s *Store) decode(sealed []byte) ([]protocol.Activity, error) {
	plain, err := s.cipher.Open(sealed)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	dec := json.NewDecoder(zr)
	var out []protocol.Activity
	for {
		var a protocol.Activity
		if err := dec.Decode(&a); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		out = append(out, a)
	}
}

func (s *Store) countPendingLocked() int64 {
	var n int64
	cur := s.st.Uploaded
	for _, day := range s.daysLocked() {
		if day < cur.Day {
			continue
		}
		off := int64(0)
		if day == cur.Day {
			off = cur.Offset
		}
		_ = s.readFrames(day, off, func(recs []protocol.Activity, _ int64) bool {
			n += int64(len(recs))
			return true
		})
	}
	return n + int64(len(s.buf))
}

func (s *Store) saveLocked() error {
	b, err := json.Marshal(s.st)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, stateFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// dayOf is the UTC day of t, or of now when t is zero.
func dayOf(t, now time.Time) string {
	if t.IsZero() {
		t = now
	}
	return t.UTC().Format(dayLayout)
}
