package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The SIEM forwarder's correctness rests on three things the database has to
// guarantee: the cursor never skips an event, two replicas never drain the same
// destination at once, and a tenant never sees another tenant's destinations.
// Everything else is formatting.

func newDest(t *testing.T, tenant store.Tenant, name string) store.SIEMDestination {
	t.Helper()
	d, err := testDB.PutSIEMDestination(context.Background(), store.SIEMDestination{
		TenantID: tenant.ID, Name: name, Kind: "syslog_tcp",
		URL: "collector.bank.example:514", MinRisk: 0, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("put destination: %v", err)
	}
	return d
}

// ingestAt stores an event and forces its received_at, which is otherwise the
// ingest transaction's clock. The forwarder's ordering and its lag window are
// both defined in terms of that column, so a test that cannot control it is
// testing nothing.
func ingestAt(t *testing.T, tenant store.Tenant, device uuid.UUID, eventID string, risk int, receivedAt time.Time) {
	t.Helper()
	ctx := context.Background()

	res, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: eventID, DeviceID: device, OccurredAt: receivedAt,
		Channel: "usb", Operation: "copy", ObjectPath: `C:\tmp\` + eventID,
		Verdict: "block", Enforced: true,
		// Without this the score function is never called and the risk argument
		// above would be silently ignored.
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil {
		t.Fatalf("ingest %s: %v", eventID, err)
	}

	conn := adminConn(t)
	if _, err := conn.Exec(ctx,
		`update events set received_at = $2 where id = $1`, res.EventUUID, receivedAt); err != nil {
		t.Fatalf("backdate received_at: %v", err)
	}
}

func TestTheCursorWalksEveryEventExactlyOnce(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "cursor")
	device := enrollTestDevice(t, tenant, "CURSOR-1").ID
	dest := newDest(t, tenant, "soc")

	// All well outside the lag window, so nothing is withheld.
	base := time.Now().Add(-time.Hour).UTC()
	for i := 0; i < 10; i++ {
		ingestAt(t, tenant, device, "ev-"+string(rune('a'+i)), 50, base.Add(time.Duration(i)*time.Second))
	}

	// The cursor starts at creation time, which is after the events above --
	// that is the "do not replay history on first configuration" rule. Rewind it
	// so this test is about walking, not about that.
	rewindCursor(t, dest.ID, base.Add(-time.Minute))

	seen := map[string]int{}
	at, id := base.Add(-time.Minute), (*uuid.UUID)(nil)

	for pass := 0; pass < 10; pass++ {
		events, err := testDB.EventsAfter(ctx, tenant.ID, at, id, 0, 3)
		if err != nil {
			t.Fatalf("events after: %v", err)
		}
		if len(events) == 0 {
			break
		}
		for _, e := range events {
			seen[e.EventID]++
		}
		last := events[len(events)-1]
		at, id = last.ReceivedAt, &last.ID
	}

	if len(seen) != 10 {
		t.Fatalf("walked %d distinct events, want 10", len(seen))
	}
	for ev, n := range seen {
		if n != 1 {
			t.Errorf("event %s delivered %d times, want exactly 1", ev, n)
		}
	}
}

// The lag window is the reason the cursor is safe at all: an ingest transaction
// that commits after its own received_at would otherwise land behind a cursor
// that has already passed it, and never be forwarded.
func TestTheLagWindowWithholdsRecentEvents(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "lag")
	device := enrollTestDevice(t, tenant, "LAG-1").ID

	base := time.Now().UTC()
	ingestAt(t, tenant, device, "old", 50, base.Add(-10*time.Minute))
	ingestAt(t, tenant, device, "fresh", 50, base.Add(-time.Second))

	from := base.Add(-time.Hour)

	withheld, err := testDB.EventsAfter(ctx, tenant.ID, from, nil, 30*time.Second, 100)
	if err != nil {
		t.Fatalf("events after: %v", err)
	}
	if len(withheld) != 1 || withheld[0].EventID != "old" {
		t.Fatalf("with a 30s lag got %s, want only the old event", ids(withheld))
	}

	all, err := testDB.EventsAfter(ctx, tenant.ID, from, nil, 0, 100)
	if err != nil {
		t.Fatalf("events after: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("with no lag got %s, want both events", ids(all))
	}
}

func TestOnlyOneHolderCanLeaseADestination(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "lease")
	dest := newDest(t, tenant, "soc")

	ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first lease: ok=%v err=%v", ok, err)
	}

	ok, _, _, err = testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-b", time.Minute)
	if err != nil {
		t.Fatalf("second lease: %v", err)
	}
	if ok {
		t.Fatal("replica-b took a lease replica-a already holds; both would drain the same cursor and every event would be delivered twice")
	}

	// The holder renews its own rather than locking itself out.
	if ok, _, _, err = testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute); err != nil || !ok {
		t.Fatalf("holder could not renew: ok=%v err=%v", ok, err)
	}

	// And releasing hands it over.
	if err := testDB.ReleaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if ok, _, _, err = testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-b", time.Minute); err != nil || !ok {
		t.Fatalf("lease was not released: ok=%v err=%v", ok, err)
	}
}

// A replica that dies mid-drain must not stall the feed forever.
func TestAnExpiredLeaseCanBeTakenOver(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "expiry")
	dest := newDest(t, tenant, "soc")

	// A lease that has already expired, as a dead replica would leave behind.
	if ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "dead", -time.Minute); err != nil || !ok {
		t.Fatalf("seed lease: ok=%v err=%v", ok, err)
	}

	ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "live", time.Minute)
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	if !ok {
		t.Fatal("an expired lease was not taken over; a replica dying mid-drain would stall the feed indefinitely")
	}
}

// The lease returns the cursor from inside the same statement, so a holder
// cannot act on a stale copy read before the previous holder advanced it.
func TestLeasingReturnsTheCurrentCursor(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "leasecursor")
	dest := newDest(t, tenant, "soc")

	want := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Millisecond)
	wantID := store.NewID()
	if ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute); err != nil || !ok {
		t.Fatalf("initial lease: ok=%v err=%v", ok, err)
	}
	if err := testDB.AdvanceSIEMCursor(ctx, tenant.ID, dest.ID, want, wantID, 4, "replica-a"); err != nil {
		t.Fatalf("advance: %v", err)
	}

	ok, at, id, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("lease: ok=%v err=%v", ok, err)
	}
	if !at.UTC().Truncate(time.Millisecond).Equal(want) {
		t.Errorf("lease returned cursor_at %s, want %s", at.UTC(), want)
	}
	if id == nil || *id != wantID {
		t.Errorf("lease returned cursor_id %v, want %s", id, wantID)
	}
}

func TestAdvancingTheCursorClearsTheFailureState(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "health")
	dest := newDest(t, tenant, "soc")

	if err := testDB.RecordSIEMFailure(ctx, tenant.ID, dest.ID, "dial tcp: connection refused"); err != nil {
		t.Fatalf("record failure: %v", err)
	}

	got := onlyDest(t, tenant)
	if got.LastError == "" {
		t.Fatal("a delivery failure was not recorded; the console would show a healthy feed that is sending nothing")
	}

	if ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute); err != nil || !ok {
		t.Fatalf("lease: ok=%v err=%v", ok, err)
	}
	if err := testDB.AdvanceSIEMCursor(ctx, tenant.ID, dest.ID, time.Now(), store.NewID(), 7, "replica-a"); err != nil {
		t.Fatalf("advance: %v", err)
	}

	got = onlyDest(t, tenant)
	if got.LastError != "" {
		t.Errorf("last_error survived a successful delivery: %q", got.LastError)
	}
	if got.LastOKAt == nil {
		t.Error("last_ok_at was not set after a successful delivery")
	}
	if got.SentTotal != 7 {
		t.Errorf("sent_total = %d, want 7", got.SentTotal)
	}
}

func TestSIEMCursorsRejectExpiredAndReplacedLeases(t *testing.T) {
	ctx := t.Context()
	tenant := newTenant(t, "siem-expired-cursor")
	dest := newDest(t, tenant, "soc")
	if ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "expired", -time.Minute); err != nil || !ok {
		t.Fatalf("lease: ok=%v err=%v", ok, err)
	}
	denied := func(holder string) {
		t.Helper()
		at := time.Now()
		stats := store.SIEMBatchStats{At: at, Sent: 5}
		if err := testDB.AdvanceSIEMCursor(ctx, tenant.ID, dest.ID, at, store.NewID(), 5, holder, stats); !errors.Is(err, store.ErrSIEMLeaseLost) {
			t.Fatalf("event cursor with %q: %v", holder, err)
		}
		if err := testDB.AdvanceSIEMIncidentCursor(ctx, tenant.ID, dest.ID, at, store.NewID(), 5, holder); !errors.Is(err, store.ErrSIEMLeaseLost) {
			t.Fatalf("incident cursor with %q: %v", holder, err)
		}
	}
	denied("expired")
	denied("")
	if ok, _, _, err := testDB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "current", time.Minute); err != nil || !ok {
		t.Fatalf("takeover: ok=%v err=%v", ok, err)
	}
	denied("expired")
	got := onlyDest(t, tenant)
	if got.SentTotal != 0 || got.CursorID != nil || got.IncidentCursorID != nil {
		t.Fatalf("stale drain wrote cursor or counters: %+v", got)
	}
	at, eventID, incidentID := time.Now(), store.NewID(), store.NewID()
	if err := testDB.AdvanceSIEMCursor(ctx, tenant.ID, dest.ID, at, eventID, 1, "current"); err != nil {
		t.Fatal(err)
	}
	if err := testDB.AdvanceSIEMIncidentCursor(ctx, tenant.ID, dest.ID, at, incidentID, 1, "current"); err != nil {
		t.Fatal(err)
	}
	got = onlyDest(t, tenant)
	if got.SentTotal != 2 || got.CursorID == nil || *got.CursorID != eventID ||
		got.IncidentCursorID == nil || *got.IncidentCursorID != incidentID {
		t.Fatalf("current drain did not commit progress: %+v", got)
	}
}

// A destination URL is where a tenant's event stream goes. Reading another
// tenant's would disclose their SOC's address; writing one would redirect it.
func TestDestinationsAreTenantIsolated(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "siem-alpha")
	beta := newTenant(t, "siem-beta")

	newDest(t, alpha, "alpha-soc")

	got, err := testDB.ListSIEMDestinations(ctx, beta.ID)
	if err != nil {
		t.Fatalf("list as beta: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("beta sees %d of alpha's destinations", len(got))
	}

	if err := testDB.DeleteSIEMDestination(ctx, beta.ID, "alpha-soc"); err != pgx.ErrNoRows {
		t.Fatalf("beta deleting alpha's destination returned %v, want ErrNoRows", err)
	}
	if len(mustList(t, alpha)) != 1 {
		t.Fatal("beta deleted alpha's destination across the tenant boundary")
	}
}

// --- helpers --------------------------------------------------------------

func rewindCursor(t *testing.T, destID uuid.UUID, to time.Time) {
	t.Helper()
	if _, err := adminConn(t).Exec(context.Background(),
		`update siem_destinations set cursor_at = $2, cursor_id = null where id = $1`,
		destID, to); err != nil {
		t.Fatalf("rewind cursor: %v", err)
	}
}

func mustList(t *testing.T, tenant store.Tenant) []store.SIEMDestination {
	t.Helper()
	got, err := testDB.ListSIEMDestinations(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("list destinations: %v", err)
	}
	return got
}

func onlyDest(t *testing.T, tenant store.Tenant) store.SIEMDestination {
	t.Helper()
	got := mustList(t, tenant)
	if len(got) != 1 {
		t.Fatalf("expected exactly one destination, got %d", len(got))
	}
	return got[0]
}

func ids(events []store.Event) string {
	out := ""
	for _, e := range events {
		if out != "" {
			out += ","
		}
		out += e.EventID
	}
	return "[" + out + "]"
}
