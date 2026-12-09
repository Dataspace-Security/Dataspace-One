package spool_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/spool"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

func newSpool(t *testing.T, maxBytes int64) (*spool.Spool, string) {
	t.Helper()
	dir := t.TempDir()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := spool.NewAESCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	s, err := spool.Open(spool.Options{Dir: dir, MaxBytes: maxBytes, Cipher: cipher})
	if err != nil {
		t.Fatalf("open spool: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func event(verdict string) protocol.Event {
	id, _ := uuid.NewV7()
	return protocol.Event{
		Schema:  protocol.Schema,
		EventID: id.String(),
		Channel: "usb",
		Object:  protocol.Object{Path: `C:\Data\Customers.xlsx`},
		Verdict: protocol.VerdictSummary{Action: verdict},
	}
}

// --- Basics ---------------------------------------------------------------

func TestRoundTrip(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)
	ev := event("block")

	if err := s.Append(ev); err != nil {
		t.Fatalf("append: %v", err)
	}

	entries, err := s.Peek(10)
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("peeked %d entries, want 1", len(entries))
	}
	if entries[0].Event.EventID != ev.EventID {
		t.Errorf("event id = %q, want %q", entries[0].Event.EventID, ev.EventID)
	}
	if entries[0].Event.Object.Path != ev.Object.Path {
		t.Errorf("path did not survive the round trip")
	}
}

// TestPeekDoesNotConsume: an event must survive an upload attempt that fails.
// Removing on read would lose the whole batch whenever the network blinked.
func TestPeekDoesNotConsume(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)
	if err := s.Append(event("block")); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		entries, err := s.Peek(10)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("peek %d returned %d entries, want 1", i, len(entries))
		}
	}
}

func TestAckRemoves(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)
	if err := s.Append(event("block")); err != nil {
		t.Fatal(err)
	}

	entries, _ := s.Peek(10)
	if err := s.Ack([]string{entries[0].Name}); err != nil {
		t.Fatalf("ack: %v", err)
	}

	remaining, _ := s.Peek(10)
	if len(remaining) != 0 {
		t.Errorf("%d entries remain after ack", len(remaining))
	}
	if count, _ := s.Stats(); count != 0 {
		t.Errorf("stats report %d entries after ack", count)
	}
}

// TestDrainsOldestFirst: events must reach the server in the order they
// happened, or an incident's first-seen and last-seen timestamps are wrong.
func TestDrainsOldestFirst(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)

	var ids []string
	for i := 0; i < 20; i++ {
		ev := event("block")
		ids = append(ids, ev.EventID)
		if err := s.Append(ev); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := s.Peek(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 20 {
		t.Fatalf("peeked %d, want 20", len(entries))
	}
	for i, e := range entries {
		if e.Event.EventID != ids[i] {
			t.Fatalf("entry %d is %s, want %s — drain order is not arrival order",
				i, e.Event.EventID, ids[i])
		}
	}
}

// --- Encryption -----------------------------------------------------------

// TestSpooledEventsAreEncryptedOnDisk: the spool holds paths to the customer's
// most sensitive files. On a stolen laptop it must not be a readable index of
// where that data lives.
func TestSpooledEventsAreEncryptedOnDisk(t *testing.T) {
	s, dir := newSpool(t, spool.DefaultMaxBytes)

	ev := event("block")
	ev.Object.Path = `C:\Secret\PatientRecords.xlsx`
	if err := s.Append(ev); err != nil {
		t.Fatal(err)
	}

	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".evt") {
			continue
		}
		found = true
		body, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "PatientRecords") {
			t.Error("the spool file contains the file path in plaintext")
		}
		if strings.Contains(string(body), ev.EventID) {
			t.Error("the spool file contains the event id in plaintext")
		}
	}
	if !found {
		t.Fatal("no spool file was written")
	}
}

func TestCorruptEntryIsDiscardedNotFatal(t *testing.T) {
	s, dir := newSpool(t, spool.DefaultMaxBytes)

	good := event("block")
	if err := s.Append(good); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(event("block")); err != nil {
		t.Fatal(err)
	}

	// Corrupt one entry the way a bad sector or an interrupted write would.
	entries, _ := s.Peek(10)
	target := filepath.Join(dir, entries[1].Name)
	if err := os.WriteFile(target, []byte("not a sealed event"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The queue must not wedge behind it.
	remaining, err := s.Peek(10)
	if err != nil {
		t.Fatalf("peek after corruption: %v", err)
	}
	if len(remaining) != 1 || remaining[0].Event.EventID != good.EventID {
		t.Errorf("got %d readable entries, want the one good event", len(remaining))
	}
	if s.OverflowCount() == 0 {
		t.Error("a discarded entry was not counted as a loss")
	}
}

// --- Overflow -------------------------------------------------------------

// TestOverflowDropsLowPriorityFirst is the rule that matters when a laptop
// spends a month offline: telemetry is expendable, evidence is not.
func TestOverflowDropsLowPriorityFirst(t *testing.T) {
	// Small enough that a handful of events fills it.
	s, _ := newSpool(t, 2048)

	var blockIDs []string
	for i := 0; i < 3; i++ {
		ev := event("block")
		blockIDs = append(blockIDs, ev.EventID)
		if err := s.Append(ev); err != nil {
			t.Fatalf("append block event: %v", err)
		}
	}
	// Now flood with low-priority telemetry.
	for i := 0; i < 40; i++ {
		_ = s.Append(event("log"))
	}

	entries, err := s.Peek(200)
	if err != nil {
		t.Fatal(err)
	}

	survived := map[string]bool{}
	for _, e := range entries {
		survived[e.Event.EventID] = true
	}
	for _, id := range blockIDs {
		if !survived[id] {
			t.Errorf("a block event was discarded to make room for telemetry")
		}
	}
	if s.OverflowCount() == 0 {
		t.Error("overflow was not counted")
	}
}

// TestSpoolFullOfEvidenceRefusesRatherThanDiscards: when everything held is
// something that must not be dropped, the correct answer is to refuse the write
// and report it, not to quietly throw away evidence.
func TestSpoolFullOfEvidenceRefusesRatherThanDiscards(t *testing.T) {
	s, _ := newSpool(t, 1024)

	appended := 0
	var lastErr error
	for i := 0; i < 100; i++ {
		if err := s.Append(event("block")); err != nil {
			lastErr = err
			break
		}
		appended++
	}

	if lastErr == nil {
		t.Fatal("the spool never reported being full")
	}
	if appended == 0 {
		t.Fatal("no events fit at all")
	}

	entries, _ := s.Peek(200)
	if len(entries) != appended {
		t.Errorf("%d entries survive, want all %d accepted block events", len(entries), appended)
	}
	if !s.Blocked() {
		t.Error("a refused write should leave the spool blocked")
	}
}

// Reading the count does not clear it; committing a reported figure does.
//
// The split matters because a spool overflows when the uplink is down, which is
// exactly when the heartbeat carrying the number fails to send. Clearing on read
// would discard the count in the one situation it exists to report.
func TestTheOverflowCountSurvivesAnUnreportedRead(t *testing.T) {
	s, _ := newSpool(t, 1024)
	for i := 0; i < 50; i++ {
		_ = s.Append(event("log"))
	}

	first := s.OverflowCount()
	if first == 0 {
		t.Fatal("no overflow recorded")
	}
	if again := s.OverflowCount(); again != first {
		t.Fatalf("reading the count changed it: %d then %d — a failed heartbeat "+
			"would lose the record of what this device threw away", first, again)
	}

	s.CommitOverflow(first)
	if after := s.OverflowCount(); after != 0 {
		t.Errorf("overflow count = %d after committing %d, want 0", after, first)
	}
}

// Events discarded while a report was in flight are still counted. Zeroing on
// commit rather than subtracting would drop them with no trace, which is the
// same silent gap this whole field exists to close.
func TestDiscardsDuringAReportAreNotLost(t *testing.T) {
	s, _ := newSpool(t, 1024)
	for i := 0; i < 50; i++ {
		_ = s.Append(event("log"))
	}

	reported := s.OverflowCount()
	if reported == 0 {
		t.Fatal("no overflow recorded")
	}

	// More arrive while the heartbeat carrying `reported` is on the wire.
	for i := 0; i < 20; i++ {
		_ = s.Append(event("log"))
	}
	during := s.OverflowCount() - reported
	if during <= 0 {
		t.Fatalf("the second burst discarded nothing; the test proves nothing")
	}

	s.CommitOverflow(reported)
	if left := s.OverflowCount(); left != during {
		t.Errorf("overflow count = %d after committing %d, want the %d discarded "+
			"while the report was in flight", left, reported, during)
	}
}

// A double commit cannot drive the counter below zero and make the next report
// read as a credit against events that really were lost.
func TestCommittingMoreThanWasCountedCannotGoNegative(t *testing.T) {
	s, _ := newSpool(t, 1024)
	for i := 0; i < 50; i++ {
		_ = s.Append(event("log"))
	}

	n := s.OverflowCount()
	s.CommitOverflow(n)
	s.CommitOverflow(n)

	if got := s.OverflowCount(); got != 0 {
		t.Errorf("overflow count = %d after a double commit, want 0", got)
	}
}

// --- Durability -----------------------------------------------------------

// TestReopenRecoversEvents: the whole point of a disk spool is surviving a
// restart. An agent that loses its queue on every service restart may as well
// not have one.
func TestReopenRecoversEvents(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, _ := spool.NewAESCipher(key)

	first, err := spool.Open(spool.Options{Dir: dir, Cipher: cipher})
	if err != nil {
		t.Fatal(err)
	}
	ev := event("block")
	if err := first.Append(ev); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := spool.Open(spool.Options{Dir: dir, Cipher: cipher})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()

	entries, err := second.Peek(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Event.EventID != ev.EventID {
		t.Errorf("got %d entries after reopen, want the spooled event", len(entries))
	}
}

// TestPartialWritesAreDiscardedOnOpen: a power loss mid-write leaves a .tmp
// file. Leaving it would leak disk forever.
func TestPartialWritesAreDiscardedOnOpen(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	cipher, _ := spool.NewAESCipher(key)

	stray := filepath.Join(dir, "p0-abc.evt.tmp")
	if err := os.WriteFile(stray, []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := spool.Open(spool.Options{Dir: dir, Cipher: cipher})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Error("a partial write survived reopening")
	}
}

// TestAckIgnoresPathsOutsideTheSpool: the names come back through an
// acknowledgement loop; a name with a traversal in it must not delete anything.
func TestAckIgnoresPathsOutsideTheSpool(t *testing.T) {
	s, dir := newSpool(t, spool.DefaultMaxBytes)

	victim := filepath.Join(filepath.Dir(dir), "important.txt")
	if err := os.WriteFile(victim, []byte("do not delete"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := s.Ack([]string{
		"../important.txt",
		"p0-" + strings.Repeat("a", 8) + ".evt/../../important.txt",
	}); err != nil {
		t.Fatalf("ack: %v", err)
	}

	if _, err := os.Stat(victim); err != nil {
		t.Error("ack deleted a file outside the spool directory")
	}
}

func TestStatsReportDepthAndSize(t *testing.T) {
	s, _ := newSpool(t, spool.DefaultMaxBytes)
	for i := 0; i < 5; i++ {
		if err := s.Append(event("warn")); err != nil {
			t.Fatal(err)
		}
	}

	count, bytes := s.Stats()
	if count != 5 {
		t.Errorf("count = %d, want 5", count)
	}
	if bytes <= 0 {
		t.Errorf("bytes = %d, want a positive size", bytes)
	}
}

func TestPriorityOf(t *testing.T) {
	cases := map[string]spool.Priority{
		"block":      spool.PriorityCritical,
		"quarantine": spool.PriorityCritical,
		"warn":       spool.PriorityHigh,
		"justify":    spool.PriorityHigh,
		// Allowed or logged with nothing found: pure telemetry.
		"log":   spool.PriorityLow,
		"allow": spool.PriorityLow,
		"":      spool.PriorityLow,
	}
	for verdict, want := range cases {
		if got := spool.PriorityOf(event(verdict)); got != want {
			t.Errorf("PriorityOf(%q) = %d, want %d", verdict, got, want)
		}
	}
	// Allowed or logged with something sensitive in it is worth more than
	// telemetry.
	for _, mut := range []func(*protocol.Event){
		func(e *protocol.Event) { e.Matches = []protocol.MatchSummary{{Detector: "aadhaar", Count: 1}} },
		func(e *protocol.Event) { e.Classification.Label = "CONFIDENTIAL" },
		func(e *protocol.Event) { e.Datasets = []protocol.DatasetHit{{}} },
		func(e *protocol.Event) { e.Fingerprints = []protocol.FingerprintHit{{}} },
	} {
		ev := event("log")
		mut(&ev)
		if got := spool.PriorityOf(ev); got != spool.PriorityNormal {
			t.Errorf("logged event with a finding: priority %d, want normal", got)
		}
	}
}
