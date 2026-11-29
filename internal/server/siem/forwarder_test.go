// Internal test: the forwarder's sink constructor is swapped out so delivery
// can be observed without a collector on the other end. The behaviour under
// test is what gets sent and when the cursor moves -- not the wire format,
// which siem_test.go covers against real sockets.
package siem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

type recordingSink struct {
	mu    sync.Mutex
	sent  [][]store.Event
	fail  error
	calls int
}

func (s *recordingSink) Send(_ context.Context, _ string, events []store.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.fail != nil {
		return s.fail
	}
	// Copied, because the caller's slice is reused across batches. Recording the
	// slice itself would make every batch look like the last one.
	batch := make([]store.Event, len(events))
	copy(batch, events)
	s.sent = append(s.sent, batch)
	return nil
}

func (s *recordingSink) Close() error { return nil }

func (s *recordingSink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent, s.calls = nil, 0
}

func (s *recordingSink) delivered() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, batch := range s.sent {
		for _, e := range batch {
			out = append(out, e.EventID)
		}
	}
	return out
}

type fixture struct {
	env    *storetest.Env
	db     *store.DB
	tenant store.Tenant
	device uuid.UUID
	dest   store.SIEMDestination
	sink   *recordingSink
	fwd    *Forwarder
	t      *testing.T
}

func newFixture(t *testing.T, minRisk int) *fixture {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "siem-"+uuid.NewString()[:8])

	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "FWD-1",
		Hostname: "fwd.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	// A URL unique to this fixture. Pass() walks every tenant's destinations,
	// so on a database that is not pristine -- which DLP_TEST_DATABASE_URL
	// explicitly allows -- a shared recording sink would also capture whatever
	// leftover destinations from earlier runs happened to have events pending,
	// and the assertions here would be about somebody else's feed.
	endpoint := fmt.Sprintf("collector-%s.bank.example:514", uuid.NewString()[:8])

	dest, err := env.DB.PutSIEMDestination(context.Background(), store.SIEMDestination{
		TenantID: tenant.ID, Name: "soc", Kind: KindSyslogTCP,
		URL: endpoint, MinRisk: minRisk, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("put destination: %v", err)
	}

	f := &fixture{
		env: env, db: env.DB, tenant: tenant, device: device.ID,
		dest: dest, sink: &recordingSink{}, t: t,
	}
	f.fwd = NewForwarder(env.DB, "dlp.example", ReachPublic, nil)
	// Only this fixture's own destination records; every other tenant's drains
	// into a sink that keeps nothing.
	f.fwd.newSink = func(d Destination) (Sink, error) {
		if d.URL != endpoint {
			return &recordingSink{}, nil
		}
		return f.sink, nil
	}
	return f
}

// ingest stores an event and backdates received_at past the lag window, since
// the forwarder deliberately will not read anything newer than that.
func (f *fixture) ingest(eventID string, risk int, age time.Duration) {
	f.t.Helper()
	ctx := context.Background()
	at := time.Now().Add(-age)

	res, err := f.db.IngestEvent(ctx, f.tenant.ID, store.IncomingEvent{
		EventID: eventID, DeviceID: f.device, OccurredAt: at,
		Channel: "usb", Operation: "copy", ObjectPath: `C:\x\` + eventID,
		Verdict: "block", Enforced: true,
		// Without this the score function is never called and every event lands
		// with risk_score 0, which would quietly make the MinRisk tests vacuous.
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil {
		f.t.Fatalf("ingest %s: %v", eventID, err)
	}

	if _, err := f.env.AdminConn(f.t).Exec(ctx,
		`update events set received_at = $2 where id = $1`, res.EventUUID, at); err != nil {
		f.t.Fatalf("backdate: %v", err)
	}
}

// rewind moves the cursor behind the seeded events. A new destination starts at
// "now" on purpose, so without this there is nothing to forward.
func (f *fixture) rewind() {
	f.t.Helper()
	if _, err := f.env.AdminConn(f.t).Exec(context.Background(),
		`update siem_destinations set cursor_at = now() - interval '1 day', cursor_id = null where id = $1`,
		f.dest.ID); err != nil {
		f.t.Fatalf("rewind: %v", err)
	}
}

func (f *fixture) pass() {
	f.t.Helper()
	if err := f.fwd.Pass(context.Background(), quietLog()); err != nil {
		f.t.Fatalf("pass: %v", err)
	}
}

func (f *fixture) reload() store.SIEMDestination {
	f.t.Helper()
	all, err := f.db.ListSIEMDestinations(context.Background(), f.tenant.ID)
	if err != nil || len(all) != 1 {
		f.t.Fatalf("reload: %v (%d rows)", err, len(all))
	}
	return all[0]
}

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestAPassForwardsEveryDueEventOnce(t *testing.T) {
	f := newFixture(t, 0)
	for i := 0; i < 5; i++ {
		f.ingest(fmt.Sprintf("ev-%d", i), 50, time.Hour)
	}
	f.rewind()

	f.pass()
	f.pass() // A second pass must find nothing left.

	got := f.sink.delivered()
	if len(got) != 5 {
		t.Fatalf("delivered %v, want 5 distinct events", got)
	}
	seen := map[string]bool{}
	for _, id := range got {
		if seen[id] {
			t.Errorf("event %s was delivered twice", id)
		}
		seen[id] = true
	}

	if n := f.reload().SentTotal; n != 5 {
		t.Errorf("sent_total = %d, want 5", n)
	}
}

// The single most important property: a delivery failure must not advance the
// cursor. A feed that skips events while the collector is down is worse than no
// feed, because the SOC believes it has coverage.
func TestAFailedDeliveryDoesNotAdvanceTheCursor(t *testing.T) {
	f := newFixture(t, 0)
	f.ingest("ev-1", 90, time.Hour)
	f.ingest("ev-2", 90, time.Hour)
	f.rewind()

	f.sink.fail = errors.New("dial tcp 10.0.0.9:514: connect: connection refused")
	f.pass()

	if got := f.sink.delivered(); len(got) != 0 {
		t.Fatalf("a failing sink recorded %v", got)
	}
	after := f.reload()
	if after.LastError == "" {
		t.Error("the failure was not recorded; the console would show a healthy feed")
	}
	if after.SentTotal != 0 {
		t.Errorf("sent_total = %d after a total failure, want 0", after.SentTotal)
	}

	// The collector comes back. Nothing may have been lost in the meantime.
	f.sink.fail = nil
	f.pass()

	got := f.sink.delivered()
	if len(got) != 2 {
		t.Fatalf("after recovery delivered %v, want both events -- the cursor advanced past an undelivered batch", got)
	}
	if f.reload().LastError != "" {
		t.Error("last_error survived a recovery")
	}
}

// MinRisk filters what is sent, but the cursor must still move past what was
// filtered -- otherwise a high threshold means re-reading the same low-risk
// events on every pass, forever.
func TestFilteredEventsStillAdvanceTheCursor(t *testing.T) {
	f := newFixture(t, 70)
	// The order matters. The high-risk event is deliberately not the newest, so
	// that advancing to "the last event I sent" and advancing to "the last event
	// I read" land in different places -- which is the whole distinction.
	f.ingest("low-1", 10, time.Hour)
	f.ingest("high-1", 90, time.Hour)
	f.ingest("low-2", 20, time.Hour)
	f.rewind()

	f.pass()

	if got := f.sink.delivered(); len(got) != 1 || got[0] != "high-1" {
		t.Fatalf("delivered %v, want only high-1", got)
	}
	if n := f.reload().SentTotal; n != 1 {
		t.Errorf("sent_total = %d, want 1 -- filtered events must not count as sent", n)
	}

	// Nothing may remain behind the cursor. Filtered events that the cursor did
	// not step over are re-read on every pass for as long as the destination
	// exists, which turns a high MinRisk into an unbounded scan.
	f.assertNothingPending()
}

// assertNothingPending fails if any event still sits ahead of the destination's
// cursor.
func (f *fixture) assertNothingPending() {
	f.t.Helper()
	d := f.reload()
	left, err := f.db.EventsAfter(context.Background(), f.tenant.ID, d.CursorAt, d.CursorID, 0, 100)
	if err != nil {
		f.t.Fatalf("read remaining: %v", err)
	}
	if len(left) != 0 {
		var ids []string
		for _, e := range left {
			ids = append(ids, e.EventID)
		}
		f.t.Fatalf("%v are still behind the cursor after a full pass; every future pass re-reads them", ids)
	}
}

// Events inside the lag window are not read at all. This is what stops an
// ingest transaction that commits late from being stepped over and never sent.
func TestEventsInsideTheLagWindowAreNotYetForwarded(t *testing.T) {
	f := newFixture(t, 0)
	f.ingest("settled", 90, time.Hour)
	f.ingest("just-now", 90, time.Second)
	f.rewind()

	f.pass()

	got := f.sink.delivered()
	if len(got) != 1 || got[0] != "settled" {
		t.Fatalf("delivered %v, want only the settled event", got)
	}

	// Not dropped -- withheld. Once it ages past the lag it must arrive.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update events set received_at = now() - interval '1 hour' where event_id = 'just-now'`); err != nil {
		t.Fatalf("age the event: %v", err)
	}
	f.pass()

	if got := f.sink.delivered(); len(got) != 2 {
		t.Fatalf("delivered %v after ageing, want both -- a withheld event was lost", got)
	}
}

// A disabled destination is off, not paused-and-catching-up.
func TestADisabledDestinationIsNotDrained(t *testing.T) {
	f := newFixture(t, 0)
	f.ingest("ev-1", 90, time.Hour)
	f.rewind()

	if _, err := f.db.PutSIEMDestination(context.Background(), store.SIEMDestination{
		TenantID: f.tenant.ID, Name: "soc", Kind: KindSyslogTCP,
		URL: "collector.bank.example:514", MinRisk: 0, Enabled: false,
	}, nil); err != nil {
		t.Fatalf("disable: %v", err)
	}

	f.pass()

	if got := f.sink.delivered(); len(got) != 0 {
		t.Fatalf("a disabled destination received %v", got)
	}
}

// Two forwarders against one destination is the multi-replica case. Exactly one
// may drain it; otherwise every event is delivered twice.
func TestASecondForwarderDoesNotDoubleSend(t *testing.T) {
	f := newFixture(t, 0)
	for i := 0; i < 4; i++ {
		f.ingest(fmt.Sprintf("ev-%d", i), 90, time.Hour)
	}
	f.rewind()

	// Replica A takes the lease and holds it, as it would while a slow collector
	// is being written to.
	held, _, _, err := f.db.LeaseSIEMDestination(context.Background(),
		f.tenant.ID, f.dest.ID, "replica-a", time.Minute)
	if err != nil || !held {
		t.Fatalf("seed lease: ok=%v err=%v", held, err)
	}

	// Replica B runs a full pass while A holds it.
	f.pass()

	if got := f.sink.delivered(); len(got) != 0 {
		t.Fatalf("a second forwarder delivered %v while another replica held the lease", got)
	}
}

// The cursor a pass acts on must be the one the lease returned, not the one
// that was listed a moment earlier.
//
// The window is real in a multi-replica deployment: replica B lists the
// destinations, replica A drains and advances the cursor and releases, then B
// takes the lease. If B trusts what it listed, it re-reads and re-sends
// everything A already delivered -- every event duplicated in the SOC's console,
// for as long as the two replicas keep trading the lease.
func TestADrainUsesTheLeasedCursorNotTheListedOne(t *testing.T) {
	f := newFixture(t, 0)
	for i := 0; i < 3; i++ {
		f.ingest(fmt.Sprintf("ev-%d", i), 90, time.Hour)
	}
	f.rewind()

	// One full pass: everything is delivered and the cursor is now current.
	f.pass()
	if got := f.sink.delivered(); len(got) != 3 {
		t.Fatalf("first pass delivered %v, want 3", got)
	}
	f.sink.reset()

	// A stale view of the destination, as another replica would hold after
	// listing before the pass above.
	stale := f.dest
	stale.CursorAt = time.Now().Add(-24 * time.Hour)
	stale.CursorID = nil

	if err := f.fwd.drain(context.Background(), stale); err != nil {
		t.Fatalf("drain: %v", err)
	}

	if got := f.sink.delivered(); len(got) != 0 {
		t.Fatalf("a stale cursor re-delivered %v; every event would be duplicated in the SOC", got)
	}
}

// The synthetic test event exists so an admin can prove a feed works before an
// incident depends on it. It must carry nothing real.
func TestTheForwarderNeverSendsEvidence(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()

	res, err := f.db.IngestEvent(ctx, f.tenant.ID, store.IncomingEvent{
		EventID: "with-evidence", DeviceID: f.device, OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "copy", ObjectPath: `C:\x\secret.csv`,
		Verdict: "block", Enforced: true,
		CreateIncident: true,
		Evidence:       []byte("Aadhaar 2234 5678 9012 belonging to a real customer"),
	}, func(int) (int, json.RawMessage) { return 90, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update events set received_at = now() - interval '1 hour' where id = $1`, res.EventUUID); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	f.rewind()

	f.pass()

	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	if len(f.sink.sent) == 0 {
		t.Fatal("nothing was delivered")
	}
	for _, batch := range f.sink.sent {
		for _, e := range batch {
			// store.Event has no evidence field at all, which is the real
			// guarantee. Rendering it proves the same thing end to end.
			// The whole number, not a fragment of it: "2234" alone also
			// turns up in the time-ordered ids of the device and incident.
			if rendered := FormatCEF("dlp.example", e); strings.Contains(rendered, "2234 5678 9012") ||
				strings.Contains(rendered, "real customer") {
				t.Fatalf("evidence reached the SIEM payload: %s", rendered)
			}
		}
	}
}

// TestTheUnverifiedMailboxReachesTheSIEMAsItsOwnField: an add-in event that
// only claims a mailbox must reach the SOC with the mailbox under its own
// key and no user -- the forwarder's read query and the CEF line both have to
// keep the claim out of suser, or the forgery 0129 closed quietly re-opens.
func TestTheUnverifiedMailboxReachesTheSIEMAsItsOwnField(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()

	res, err := f.db.IngestEvent(ctx, f.tenant.ID, store.IncomingEvent{
		EventID: "addin-only", DeviceID: f.device, OccurredAt: time.Now().Add(-time.Hour),
		Channel: "email", Operation: "send",
		UnverifiedMailbox: "josef.k@example.com",
		Verdict:           "block", Enforced: true,
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update events set received_at = now() - interval '1 hour' where id = $1`, res.EventUUID); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	f.rewind()

	f.pass()

	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	var e *store.Event
	for _, batch := range f.sink.sent {
		for i := range batch {
			if batch[i].UnverifiedMailbox != "" {
				e = &batch[i]
			}
		}
	}
	if e == nil {
		t.Fatalf("the add-in event did not reach the sink with its claimed mailbox: %+v", f.sink.sent)
	}
	if e.ActorUser != "" {
		t.Errorf("the forwarder repopulated the user from the claimed mailbox: %q", e.ActorUser)
	}
	if e.UnverifiedMailbox != "josef.k@example.com" {
		t.Errorf("the claimed mailbox = %q", e.UnverifiedMailbox)
	}
	if line := FormatCEF("dlp.example", *e); strings.Contains(line, "suser=") || !strings.Contains(line, `dsUnverifiedMailbox=josef.k@example.com`) {
		t.Errorf("the rendered line misreports the claim: %s", line)
	}
}

// The destination survives the whole path: ingest, the forwarder's own query,
// and the rendered line.
//
// Worth its own end-to-end test rather than trusting FormatCEF's unit tests.
// The formatter was only ever given a store.Event built in a test file, and the
// query that builds the real one did not select the destination columns -- so
// every assertion about the rendering was true while the SOC received nothing.
func TestTheDestinationSurvivesToTheDeliveredLine(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()

	res, err := f.db.IngestEvent(ctx, f.tenant.ID, store.IncomingEvent{
		EventID: "with-destination", DeviceID: f.device, OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "copy", ObjectPath: `C:\x\customers.csv`,
		DestinationKind: "removable", DestinationDetail: "4C530001120207115172",
		DestinationVID: "0781", DestinationPID: "5583",
		Verdict: "block", Enforced: true, CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 90, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update events set received_at = now() - interval '1 hour' where id = $1`, res.EventUUID); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	f.rewind()

	f.pass()

	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	if len(f.sink.sent) == 0 {
		t.Fatal("nothing was delivered")
	}
	var found bool
	for _, batch := range f.sink.sent {
		for _, e := range batch {
			if e.EventID != "with-destination" {
				continue
			}
			found = true
			line := FormatCEF("dlp.example", e)
			for _, want := range []string{
				"dsDestination=removable",
				"dsDestinationDetail=4C530001120207115172",
				"dsUsbVendor=0781",
				"dsUsbProduct=5583",
			} {
				if !strings.Contains(line, want) {
					t.Errorf("%s never reached the SIEM:\n%s", want, line)
				}
			}
		}
	}
	if !found {
		t.Fatal("the event was not delivered at all")
	}
}

// A workspace whose plan no longer includes SIEM export is paused, not
// dropped: nothing is sent, the destination says why, and the cursor stays
// put so an upgrade fills the gap at the forwarder's usual pace.
func TestAPlanWithoutSIEMPausesTheFeedAndSaysWhy(t *testing.T) {
	f := newFixture(t, 0)
	f.ingest("ev-1", 90, time.Hour)
	f.rewind()

	allowed := false
	f.fwd.WithPlanCheck(func(_ context.Context, tenantID uuid.UUID) bool {
		return tenantID != f.tenant.ID || allowed
	})
	f.pass()

	if got := f.sink.delivered(); len(got) != 0 {
		t.Fatalf("a paused feed delivered %v", got)
	}
	if e := f.reload().LastError; !strings.Contains(e, "Team plan") {
		t.Errorf("last_error = %q, want it to say the feed is paused for the plan", e)
	}

	allowed = true
	f.pass()
	if got := f.sink.delivered(); len(got) != 1 {
		t.Fatalf("after upgrading delivered %v, want the event held while paused", got)
	}
	if e := f.reload().LastError; e != "" {
		t.Errorf("last_error = %q after resuming, want it cleared", e)
	}
}
