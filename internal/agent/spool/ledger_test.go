package spool_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/spool"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func openAt(t *testing.T, dir string, key []byte, maxBytes int64) *spool.Spool {
	t.Helper()
	c, err := spool.NewAESCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := spool.Open(spool.Options{Dir: dir, MaxBytes: maxBytes, Cipher: c})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func found(verdict string) protocol.Event {
	ev := event(verdict)
	ev.Matches = []protocol.MatchSummary{{Detector: "aadhaar", Count: 1}}
	return ev
}

// Rule 3: a restart between losing events and reporting them must not erase
// the record. A spool overflows because the uplink is down, and laptops whose
// uplink is down get rebooted.
func TestTheDropLedgerSurvivesARestart(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	s := openAt(t, dir, key, 2048)
	for i := 0; i < 40; i++ {
		_ = s.Append(event("log"))
	}
	before := s.DropReport()
	if before == nil || before.Count == 0 {
		t.Fatal("nothing was dropped; the test needs a smaller spool")
	}
	_ = s.Close()

	s = openAt(t, dir, key, 2048)
	defer s.Close()
	after := s.DropReport()
	if after == nil || after.Count != before.Count || after.ByReason[spool.DropEvicted] != before.Count {
		t.Fatalf("after a restart the ledger says %+v, before it said %+v", after, before)
	}
	if s.OverflowCount() != before.Count {
		t.Fatalf("OverflowCount %d after restart, want %d", s.OverflowCount(), before.Count)
	}
}

// The least valuable events go first: telemetry with nothing found before a
// logged event that found something, and both before a warning.
func TestEvictionTakesTheLowestValueFirst(t *testing.T) {
	s, _ := newSpool(t, 6000)
	var keep []string
	for i := 0; i < 3; i++ {
		w := event("warn")
		keep = append(keep, w.EventID)
		if err := s.Append(w); err != nil {
			t.Fatal(err)
		}
	}
	var normal []string
	for i := 0; i < 3; i++ {
		n := found("log")
		normal = append(normal, n.EventID)
		if err := s.Append(n); err != nil {
			t.Fatal(err)
		}
	}
	// Fill with telemetry until it rotates.
	for i := 0; i < 60; i++ {
		_ = s.Append(event("allow"))
	}
	entries, err := s.Peek(1000)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Event.EventID] = true
	}
	for _, id := range append(keep, normal...) {
		if !have[id] {
			t.Fatal("a warning or a logged event with a finding was evicted while telemetry remained")
		}
	}
	r := s.DropReport()
	if r == nil || r.ByPriority["low"] == 0 || r.ByPriority["normal"] != 0 || r.ByPriority["high"] != 0 {
		t.Fatalf("drop report %+v: only low-value telemetry should have gone", r)
	}
}

// Block and quarantine events are never evicted. A spool full of them refuses
// the next one -- and that refusal is a recorded loss, not a silent one.
func TestRefusedEventsAreRecorded(t *testing.T) {
	s, _ := newSpool(t, 1024)
	refused := 0
	for i := 0; i < 100; i++ {
		if err := s.Append(event("block")); err != nil {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("the spool never filled")
	}
	r := s.DropReport()
	if r == nil || r.Count != refused || r.ByReason[spool.DropRefused] != refused || r.ByPriority["critical"] != refused {
		t.Fatalf("refused %d block events; drop report %+v", refused, r)
	}
	if r.ByReason[spool.DropEvicted] != 0 {
		t.Fatal("a block event was evicted")
	}
}

// The report says when the lost events happened, read from their UUIDv7 ids.
func TestTheDropReportBoundsWhenTheLostEventsHappened(t *testing.T) {
	s, _ := newSpool(t, 2048)
	start := time.Now().Add(-time.Second)
	for i := 0; i < 40; i++ {
		_ = s.Append(event("log"))
	}
	r := s.DropReport()
	if r == nil {
		t.Fatal("nothing dropped")
	}
	if r.OldestAt.Before(start) || r.NewestAt.After(time.Now().Add(time.Second)) || r.NewestAt.Before(r.OldestAt) {
		t.Fatalf("oldest %v, newest %v, test started %v", r.OldestAt, r.NewestAt, start)
	}
	if r.Since.IsZero() {
		t.Fatal("no since")
	}
}

// Committing an acknowledged report subtracts exactly what it carried, the
// breakdown included; losses recorded meanwhile stay to be reported.
func TestCommitDropsSubtractsTheReport(t *testing.T) {
	s, _ := newSpool(t, 2048)
	for i := 0; i < 40; i++ {
		_ = s.Append(event("log"))
	}
	r := s.DropReport()
	for i := 0; i < 20; i++ {
		_ = s.Append(event("log"))
	}
	later := s.DropReport().Count - r.Count
	if later == 0 {
		t.Fatal("no further drops; the test needs more appends")
	}
	s.CommitDrops(r)
	left := s.DropReport()
	if left == nil || left.Count != later || left.ByReason[spool.DropEvicted] != later || left.ByPriority["low"] != later {
		t.Fatalf("after committing %d of %d: %+v", r.Count, r.Count+later, left)
	}
	s.CommitDrops(left)
	if s.DropReport() != nil {
		t.Fatal("everything committed, yet a report remains")
	}
	s.CommitDrops(left) // a double commit is harmless
	if s.OverflowCount() != 0 {
		t.Fatal("double commit went negative")
	}
}

// PRD: at least seven days of events (or 500 MB). Nothing in the spool ages
// an event out: one from eight days ago is still delivered.
func TestEventsAreNeverExpiredByAge(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)
	old := event("log")
	old.OccurredAt = time.Now().Add(-8 * 24 * time.Hour)
	if err := s.Append(old); err != nil {
		t.Fatal(err)
	}
	entries, err := s.Peek(10)
	if err != nil || len(entries) != 1 || entries[0].Event.EventID != old.EventID {
		t.Fatalf("an eight-day-old event was not delivered: %v %v", entries, err)
	}
	if s.DropReport() != nil {
		t.Fatal("something was recorded as lost")
	}
}

// Sizing: 500 MB holds well over seven days of a busy endpoint. A typical
// sealed event is about 1 KB; at one event every ten seconds around the
// clock -- several times an office laptop's rate -- a week is about 60,000
// events, roughly 60 MB.
func TestAWeekOfEventsFitsTheDefaultCap(t *testing.T) {
	s, dir := newSpool(t, spool.DefaultMaxBytes)
	ev := found("log")
	ev.Object.Path = `C:\Users\someone\Documents\Quarterly customer extract - final (2).xlsx`
	if err := s.Append(ev); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	var size int64
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".evt" {
			info, _ := e.Info()
			size = info.Size()
		}
	}
	const weekAtOnePerTenSeconds = 7 * 24 * 360
	if size == 0 || size*weekAtOnePerTenSeconds > spool.DefaultMaxBytes/4 {
		t.Fatalf("one event is %d bytes; a week at one per ten seconds is %d MB, too close to the %d MB cap",
			size, size*weekAtOnePerTenSeconds>>20, spool.DefaultMaxBytes>>20)
	}
}
