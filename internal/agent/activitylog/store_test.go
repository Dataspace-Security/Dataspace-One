package activitylog

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/spool"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T, c *clock, maxBytes int64) (*Store, string) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	ci, err := spool.NewAESCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := Open(Options{Dir: dir, Cipher: ci, Now: c.now, MaxBytes: maxBytes, RetentionDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func rec(at time.Time) protocol.Activity {
	return protocol.Activity{Schema: protocol.ActivitySchema, ActivityID: uuid.NewString(),
		DeviceID: "d", OccurredAt: at, Channel: "usb", Operation: "file_copy",
		Object: protocol.Object{Path: "~/Documents/a.xlsx", Size: 10}, Verdict: "allow", Inspected: true}
}

func TestAppendFlushPendingCommit(t *testing.T) {
	c := &clock{time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	s, dir := newStore(t, c, 0)
	for i := 0; i < 5; i++ {
		s.Append(rec(c.t))
	}
	if got, _, _ := s.Pending(100); len(got) != 0 {
		t.Fatalf("unflushed records were served: %d", len(got))
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	got, cur, err := s.Pending(100)
	if err != nil || len(got) != 5 {
		t.Fatalf("pending = %d, %v", len(got), err)
	}
	if err := s.Commit(cur, len(got)); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Pending(100); len(got) != 0 {
		t.Fatalf("committed records served again: %d", len(got))
	}
	// The file is sealed: the path is not readable in it.
	b, _ := os.ReadFile(filepath.Join(dir, "2026-12-11.log"))
	if len(b) == 0 || containsBytes(b, "a.xlsx") {
		t.Fatalf("day file missing or not sealed")
	}
	// Reopen: the cursor survives.
	s2, err := Open(Options{Dir: dir, Cipher: s.cipher, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s2.Pending(100); len(got) != 0 {
		t.Fatalf("cursor lost on reopen: %d pending", len(got))
	}
}

func TestPendingRespectsMaxByWholeFrames(t *testing.T) {
	c := &clock{time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	s, _ := newStore(t, c, 0)
	for f := 0; f < 3; f++ {
		for i := 0; i < 4; i++ {
			s.Append(rec(c.t))
		}
		_ = s.Flush()
	}
	got, cur, _ := s.Pending(6)
	if len(got) != 4 {
		t.Fatalf("want one whole frame of 4, got %d", len(got))
	}
	_ = s.Commit(cur, len(got))
	got, _, _ = s.Pending(100)
	if len(got) != 8 {
		t.Fatalf("want the remaining 8, got %d", len(got))
	}
}

func TestReceiptsChainAndOnlyForUploadedPastDays(t *testing.T) {
	c := &clock{time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)}
	s, _ := newStore(t, c, 0)
	s.Append(rec(c.t))
	s.Append(rec(c.t))
	_ = s.Flush()
	c.t = c.t.Add(24 * time.Hour) // 11 Dec
	s.Append(rec(c.t))
	_ = s.Flush()

	if rs, _ := s.Receipts(); len(rs) != 0 {
		t.Fatalf("receipt before the day was uploaded: %+v", rs)
	}
	got, cur, _ := s.Pending(100)
	_ = s.Commit(cur, len(got))
	rs, err := s.Receipts()
	if err != nil || len(rs) != 1 || rs[0].Day != "2026-12-10" || rs[0].Count != 2 || rs[0].PrevSHA256 != "" {
		t.Fatalf("receipts = %+v, %v", rs, err)
	}
	_ = s.CommitReceipts(rs, []string{"2026-12-10"})
	if again, _ := s.Receipts(); len(again) != 0 {
		t.Fatalf("acknowledged receipt sent again: %+v", again)
	}

	c.t = c.t.Add(24 * time.Hour) // 12 Dec: 11 Dec is complete
	rs2, _ := s.Receipts()
	if len(rs2) != 1 || rs2[0].PrevSHA256 != rs[0].SHA256 {
		t.Fatalf("receipt not chained: %+v", rs2)
	}
}

func TestLateRecordForReceiptedDayGoesToToday(t *testing.T) {
	c := &clock{time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)}
	s, dir := newStore(t, c, 0)
	s.Append(rec(c.t))
	_ = s.Flush()
	c.t = c.t.Add(24 * time.Hour)
	got, cur, _ := s.Pending(100)
	_ = s.Commit(cur, len(got))
	rs, _ := s.Receipts()
	_ = s.CommitReceipts(rs, []string{"2026-12-10"})
	before, _ := os.Stat(filepath.Join(dir, "2026-12-10.log"))

	s.Append(rec(time.Date(2026, 12, 10, 23, 59, 0, 0, time.UTC)))
	_ = s.Flush()
	after, _ := os.Stat(filepath.Join(dir, "2026-12-10.log"))
	if after.Size() != before.Size() {
		t.Fatalf("a receipted day was appended to")
	}
	if _, err := os.Stat(filepath.Join(dir, "2026-12-11.log")); err != nil {
		t.Fatalf("late record not written to today: %v", err)
	}
}

func TestPruneKeepsUnreceiptedUntilCapAndCountsEvictions(t *testing.T) {
	c := &clock{time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)}
	s, _ := newStore(t, c, 0)
	s.Append(rec(c.t))
	_ = s.Flush()
	c.t = c.t.AddDate(0, 0, 60) // past the 30-day retention
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if st := s.State(); st.Days != 1 {
		t.Fatalf("an unuploaded, unreceipted day was pruned for age: %+v", st)
	}
	got, cur, _ := s.Pending(100)
	_ = s.Commit(cur, len(got))
	rs, _ := s.Receipts()
	_ = s.CommitReceipts(rs, []string{"2026-10-01"})
	s.Append(rec(c.t)) // a newer day, so the old one is behind the cursor
	_ = s.Flush()
	got, cur, _ = s.Pending(100)
	_ = s.Commit(cur, len(got))
	_ = s.Prune()
	if st := s.State(); st.Days != 1 || st.OldestDay != "2026-11-30" || st.DaysEvicted != 0 {
		t.Fatalf("receipted old day not pruned: %+v", st)
	}

	// The cap: a tiny limit evicts the oldest unreceipted day and counts it.
	c2 := &clock{time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	small, _ := newStore(t, c2, 1)
	small.Append(rec(c2.t))
	_ = small.Flush()
	c2.t = c2.t.Add(24 * time.Hour)
	small.Append(rec(c2.t))
	_ = small.Flush()
	_ = small.Prune()
	if st := small.State(); st.Days != 1 || st.DaysEvicted != 1 {
		t.Fatalf("cap eviction not counted: %+v", st)
	}
}

func TestTornTailIsIgnored(t *testing.T) {
	c := &clock{time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	s, dir := newStore(t, c, 0)
	s.Append(rec(c.t))
	_ = s.Flush()
	f, _ := os.OpenFile(filepath.Join(dir, "2026-12-11.log"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.Write([]byte{0, 0, 1, 0, 'x', 'y'}) // a frame header promising 256 bytes, then 2
	_ = f.Close()
	got, _, err := s.Pending(100)
	if err != nil || len(got) != 1 {
		t.Fatalf("torn tail broke the day: %d, %v", len(got), err)
	}
}

func containsBytes(b []byte, s string) bool {
	return len(s) > 0 && string(b) != "" && indexOf(b, []byte(s)) >= 0
}

func indexOf(b, sub []byte) int {
	for i := 0; i+len(sub) <= len(b); i++ {
		if string(b[i:i+len(sub)]) == string(sub) {
			return i
		}
	}
	return -1
}
