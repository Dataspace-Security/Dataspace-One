package retention

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The sweep against a real database. The interesting properties are not "it
// deletes things" -- that is the store's tests -- but the ones that only appear
// once the classes, the windows and the fleet are put together: that each class
// is measured against its own window, that a tenant on the defaults is swept
// without ever having configured anything, that the pass keeps going when one
// tenant fails, and that a deletion leaves an audit record.

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fixture struct {
	env    *storetest.Env
	db     *store.DB
	tenant store.Tenant
	device store.Device
	now    time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "alpha")

	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "SWEEP-1",
		Hostname: "sweep.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return &fixture{env: env, db: env.DB, tenant: tenant, device: device, now: time.Now()}
}

func (f *fixture) ingest(t *testing.T, id string, age time.Duration, evidence []byte, incident bool) {
	t.Helper()
	_, err := f.db.IngestEvent(context.Background(), f.tenant.ID, store.IncomingEvent{
		EventID:        id,
		DeviceID:       f.device.ID,
		OccurredAt:     f.now.Add(-age),
		Channel:        "usb",
		Operation:      "write",
		ActorUser:      "samiran@bank.example",
		ObjectPath:     `E:\` + id + ".csv",
		Label:          "restricted",
		Matches:        json.RawMessage(`{"aadhaar":{"count":3}}`),
		Verdict:        "block",
		Evidence:       evidence,
		CreateIncident: incident,
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func (f *fixture) sweeper() *Sweeper {
	return NewSweeper(f.db, func() time.Time { return f.now }, quiet(), nil)
}

func (f *fixture) events(t *testing.T) map[string]bool {
	t.Helper()
	rows, err := f.db.ListEvents(context.Background(), f.tenant.ID, store.EventFilter{Limit: 500})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	out := map[string]bool{}
	for _, e := range rows {
		out[e.EventID] = true
	}
	return out
}

func TestEachClassIsMeasuredAgainstItsOwnWindow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// Evidence at 365 days, events at 400. The middle row is the one that proves
	// the two windows are separate rather than one window applied twice: it is
	// past the evidence window and inside the event window, so it must end the
	// pass present but stripped.
	f.ingest(t, "ancient", 500*24*time.Hour, []byte("sealed"), false)
	f.ingest(t, "middle", 380*24*time.Hour, []byte("sealed"), false)
	f.ingest(t, "recent", 10*24*time.Hour, []byte("sealed"), false)

	report, err := f.sweeper().Tenant(ctx, f.tenant.ID, SettingsFor(nil, f.tenant.ID))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}

	if report.Events != 1 {
		t.Errorf("deleted %d events, want 1", report.Events)
	}
	// "ancient" is deleted outright, so its evidence is not separately expired:
	// evidence runs first, and at that point the row is still there.
	if report.Evidence != 2 {
		t.Errorf("expired evidence on %d events, want 2", report.Evidence)
	}

	left := f.events(t)
	if left["ancient"] {
		t.Error("an event past the event window survived")
	}
	if !left["middle"] || !left["recent"] {
		t.Fatal("an event inside the event window was deleted")
	}

	if f.hasEvidence(t, "middle") {
		t.Error("evidence past the evidence window is still stored on a surviving event")
	}
	if !f.hasEvidence(t, "recent") {
		t.Error("evidence inside its window was destroyed")
	}
}

func (f *fixture) hasEvidence(t *testing.T, eventID string) bool {
	t.Helper()
	conn := f.env.AdminConn(t)
	var present bool
	if err := conn.QueryRow(context.Background(),
		`select evidence is not null from events where tenant_id = $1 and event_id = $2`,
		f.tenant.ID, eventID).Scan(&present); err != nil {
		t.Fatalf("read evidence flag: %v", err)
	}
	return present
}

func TestATenantThatNeverConfiguredAnythingIsStillSwept(t *testing.T) {
	f := setup(t)
	f.ingest(t, "ancient", 500*24*time.Hour, nil, false)

	// Pass, not Tenant: the fleet-wide path, which is the one that has to find a
	// tenant with no settings row and apply the shipped windows anyway.
	// Retention that starts when somebody opens a settings page is retention
	// that does not apply to the customers who never open it.
	f.sweeper().Pass(context.Background())

	if f.events(t)["ancient"] {
		t.Fatal("a tenant on the default windows was not swept")
	}
}

func TestAShortenedWindowTakesEffectOnTheNextPass(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	f.ingest(t, "sixty-days", 60*24*time.Hour, nil, false)

	f.sweeper().Pass(ctx)
	if !f.events(t)["sixty-days"] {
		t.Fatal("a 60-day-old event was deleted under the 400-day default")
	}

	if _, err := f.db.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: 30, EvidenceDays: 30, IncidentDays: 365,
	}); err != nil {
		t.Fatalf("shorten retention: %v", err)
	}

	f.sweeper().Pass(ctx)
	if f.events(t)["sixty-days"] {
		t.Fatal("the shortened window was not applied")
	}
}

// TestASettingsFailureStopsThePassRatherThanUsingDefaults is the one place in
// this package where the safe answer is to do nothing.
//
// If the settings query fails and the sweep carries on with Defaults, a tenant
// holding events for two years has them cut to 400 days because one query went
// wrong -- and the data is not coming back. Retention running late is
// recoverable. Retention running on the wrong numbers is not.
func TestASettingsFailureStopsThePassRatherThanUsingDefaults(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// Well past the default window, so a pass that fell back to Defaults would
	// delete it. Its own tenant's setting is longer, which is the situation a
	// silent fallback destroys.
	f.ingest(t, "ancient", 500*24*time.Hour, nil, false)
	if _, err := f.db.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: 3000, EvidenceDays: 90, IncidentDays: 3000,
	}); err != nil {
		t.Fatalf("set a long window: %v", err)
	}

	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(ctx, `revoke select on retention_settings from dlp_system`); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(),
			`grant select on retention_settings to dlp_system`); err != nil {
			t.Fatalf("restore grant: %v", err)
		}
	})

	f.sweeper().Pass(ctx)

	if !f.events(t)["ancient"] {
		t.Fatal("the sweep deleted on the default window after failing to read the tenant's own")
	}
}

// TestOneTenantsFailureDoesNotStopTheRest: a tenant that cannot be swept must
// not take the fleet with it. A tenant missed is one tenant's problem; a worker
// that gave up is everyone's.
func TestOneTenantsFailureDoesNotStopTheRest(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.ingest(t, "ancient", 500*24*time.Hour, nil, false)

	// A tenant id with no tenant row behind it -- what a tenant deleted between
	// AllTenantIDs and this call looks like. It must be a quiet no-op rather
	// than an error, because an error here is a warning in the log on every pass
	// forever, and the log is where a real failure has to be visible.
	unknown := uuid.MustParse("00000000-0000-0000-0000-00000000beef")
	report, err := f.sweeper().Tenant(ctx, unknown, SettingsFor(nil, unknown))
	if err != nil {
		t.Fatalf("sweeping a tenant that has gone should be a no-op, not an error: %v", err)
	}
	if report.Deleted() {
		t.Fatalf("an unknown tenant reported deletions: %+v", report)
	}

	// And the fleet pass still reaches a tenant with work to do.
	f.sweeper().Pass(ctx)
	if f.events(t)["ancient"] {
		t.Fatal("the fleet pass did not reach a tenant with data past its window")
	}
}

func TestADeletionIsAudited(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.ingest(t, "ancient", 500*24*time.Hour, nil, false)

	before := f.auditActions(t)
	if _, err := f.sweeper().Tenant(ctx, f.tenant.ID, SettingsFor(nil, f.tenant.ID)); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	after := f.auditActions(t)

	// "Your events are gone and there is no record of why" is the complaint this
	// exists to answer. The chain is what makes the answer worth anything.
	if after["retention.swept"] != before["retention.swept"]+1 {
		t.Fatalf("a deletion wrote %d audit entries, want 1",
			after["retention.swept"]-before["retention.swept"])
	}

	if _, err := f.db.VerifyAuditChain(ctx, f.tenant.ID); err != nil {
		t.Errorf("the audit chain no longer verifies after the sweep wrote to it: %v", err)
	}
}

func TestASweepThatDeletesNothingWritesNothing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.ingest(t, "recent", time.Hour, nil, false)

	before := f.auditActions(t)
	// Twice, because the worker runs four times a day for the life of the
	// deployment and an audit log full of "deleted 0 rows" is one nobody reads.
	f.sweeper().Pass(ctx)
	f.sweeper().Pass(ctx)

	if got := f.auditActions(t)["retention.swept"] - before["retention.swept"]; got != 0 {
		t.Fatalf("two empty sweeps wrote %d audit entries", got)
	}
}

func (f *fixture) auditActions(t *testing.T) map[string]int {
	t.Helper()
	conn := f.env.AdminConn(t)
	rows, err := conn.Query(context.Background(),
		`select action, count(*) from audit_log where tenant_id = $1 group by action`, f.tenant.ID)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out[action] = n
	}
	return out
}

func TestTheCapLeavesTheRestForTheNextPass(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// Batch is 5,000 and the cap is 200,000, so reaching either with real rows
	// would take a minute of inserts. The drain loop is exercised directly
	// instead, with a stub that reports a full batch every time -- which is what
	// an unbounded backlog looks like from inside the loop.
	calls := 0
	total, capped, err := f.sweeper().drain(ctx, "events", func(limit int) (int64, error) {
		calls++
		return int64(limit), nil
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if !capped {
		t.Error("an inexhaustible backlog did not report being capped")
	}
	if total != MaxPerTenantPerClass {
		t.Errorf("drained %d, want the cap of %d", total, MaxPerTenantPerClass)
	}
	if calls != MaxPerTenantPerClass/Batch {
		t.Errorf("made %d batch calls, want %d", calls, MaxPerTenantPerClass/Batch)
	}
}

func TestDrainStopsOnAShortBatch(t *testing.T) {
	f := setup(t)

	calls := 0
	total, capped, err := f.sweeper().drain(context.Background(), "events", func(limit int) (int64, error) {
		calls++
		if calls == 1 {
			return int64(limit), nil
		}
		return 3, nil
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if capped {
		t.Error("an exhausted backlog reported being capped")
	}
	if total != int64(Batch+3) {
		t.Errorf("drained %d, want %d", total, Batch+3)
	}
	// A short batch means the predicate is exhausted; asking again is a wasted
	// round trip per class per tenant per pass.
	if calls != 2 {
		t.Errorf("made %d batch calls, want 2", calls)
	}
}

func TestACancelledContextStopsWithoutLosingWork(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())

	calls := 0
	total, capped, err := f.sweeper().drain(ctx, "events", func(limit int) (int64, error) {
		calls++
		cancel()
		return int64(limit), nil
	})
	// Not an error: a shutdown mid-drain is normal, everything deleted so far is
	// committed, and the next pass picks up where this one stopped. Reporting it
	// as a failure would put a warning in the log on every deployment.
	if err != nil {
		t.Fatalf("a cancelled drain reported an error: %v", err)
	}
	if capped {
		t.Error("a cancelled drain reported hitting the cap")
	}
	if total != int64(Batch) {
		t.Errorf("lost the count of what was already deleted: %d", total)
	}
	if calls != 1 {
		t.Errorf("kept deleting after cancellation: %d calls", calls)
	}
}

// The floors in this package exist so the API can refuse a bad value with a
// readable sentence. The database is what actually holds the line. If the two
// drift, one of them is lying to somebody.
func TestFloorsMatchTheDatabase(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// One below each floor must be refused by both.
	for _, tc := range []struct {
		name string
		in   store.RetentionSettings
	}{
		{"events", store.RetentionSettings{EventDays: MinEventDays - 1, EvidenceDays: 10, IncidentDays: 365}},
		{"evidence", store.RetentionSettings{EventDays: 400, EvidenceDays: MinEvidenceDays - 1, IncidentDays: 365}},
		{"incidents", store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: MinIncidentDays - 1}},
		{"ceiling", store.RetentionSettings{EventDays: MaxDays + 1, EvidenceDays: 90, IncidentDays: 365}},
		{"lake", store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 365, LakeDays: MinLakeDays - 1}},
		{"lake ceiling", store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 365, LakeDays: MaxDays + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(tc.in); err == nil {
				t.Error("this package accepted it")
			}
			tc.in.TenantID = f.tenant.ID
			if _, err := f.db.PutRetentionSettings(ctx, tc.in); err == nil {
				t.Error("the database accepted it")
			}
		})
	}

	// And the floor itself must be accepted by both, or the constraint is
	// stricter than the number this package advertises.
	floor := store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: MinEventDays,
		EvidenceDays: MinEvidenceDays, IncidentDays: MinIncidentDays,
		LakeDays: MinLakeDays,
	}
	if err := Validate(floor); err != nil {
		t.Errorf("this package refused its own floor: %v", err)
	}
	saved, err := f.db.PutRetentionSettings(ctx, floor)
	if err != nil {
		t.Fatalf("the database refused the floor this package advertises: %v", err)
	}
	if saved.LakeDays != MinLakeDays {
		t.Errorf("stored lake_days %d, want %d", saved.LakeDays, MinLakeDays)
	}

	// A caller that does not name lake_days (an old client) must neither fail
	// the constraint nor reset what is stored.
	omitted := floor
	omitted.LakeDays = 0
	kept, err := f.db.PutRetentionSettings(ctx, omitted)
	if err != nil {
		t.Fatalf("a write without lake_days was refused: %v", err)
	}
	if kept.LakeDays != MinLakeDays {
		t.Errorf("a write without lake_days changed it to %d, want it kept at %d", kept.LakeDays, MinLakeDays)
	}
}

// Defaults.LakeDays is duplicated by the NOT NULL column default in 0077, which
// a NOT NULL add requires. A tenant that has a row but never chose a lake window
// gets the column default, so the two must be the same number.
func TestLakeDaysDefaultMatchesTheDatabase(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// A first write that omits lake_days takes the shipped default.
	saved, err := f.db.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: 400, EvidenceDays: 90, IncidentDays: 365,
	})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if saved.LakeDays != Defaults.LakeDays {
		t.Errorf("a new row without lake_days stored %d, want Defaults.LakeDays %d", saved.LakeDays, Defaults.LakeDays)
	}

	// And a row inserted without naming the column gets the column default.
	conn := f.env.AdminConn(t)
	other := f.tenant.ID
	if _, err := conn.Exec(ctx, `delete from retention_settings where tenant_id = $1`, other); err != nil {
		// dlp_system has no delete; the admin connection does. If even that
		// is refused, fall back to asserting only the Go-side default above.
		t.Skipf("cannot reset the row to probe the column default: %v", err)
	}
	if _, err := conn.Exec(ctx,
		`insert into retention_settings (tenant_id, event_days, evidence_days, incident_days)
		 values ($1, 400, 90, 365)`, other); err != nil {
		t.Fatalf("insert without lake_days: %v", err)
	}
	var got int
	if err := conn.QueryRow(ctx, `select lake_days from retention_settings where tenant_id = $1`, other).Scan(&got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if got != Defaults.LakeDays {
		t.Errorf("column default is %d, Defaults.LakeDays is %d", got, Defaults.LakeDays)
	}
}

func TestCapToPlanShortensEventsAndEvidenceButNeverIncidents(t *testing.T) {
	s := Defaults // 400 / 90 / 7 years, lake 365
	got := CapToPlan(s, 30)
	if got.EventDays != 30 || got.EvidenceDays != 30 {
		t.Errorf("capped to 30: events %d evidence %d, want 30 and 30", got.EventDays, got.EvidenceDays)
	}
	if got.LakeDays != 30 {
		t.Errorf("capped to 30: lake %d, want 30: the lake is a second copy of the event stream", got.LakeDays)
	}
	if got.IncidentDays != s.IncidentDays {
		t.Errorf("incidents %d, want %d: the incident record is never cut by a plan", got.IncidentDays, s.IncidentDays)
	}
	if got := CapToPlan(store.RetentionSettings{EventDays: 30, EvidenceDays: 14, IncidentDays: 365}, 30); got.EvidenceDays != 14 {
		t.Errorf("a window already inside the cap was changed to %d", got.EvidenceDays)
	}
	if got := CapToPlan(s, 0); got != s {
		t.Errorf("no cap changed the settings: %+v", got)
	}
}

// The plan cap is the one path in the product that deletes data because of
// billing; it must take events past the cap and leave the incident record.
func TestAPlanCapIsAppliedByThePassAndKeepsIncidents(t *testing.T) {
	f := setup(t)
	f.ingest(t, "sixty-days", 60*24*time.Hour, nil, true)
	f.ingest(t, "ten-days", 10*24*time.Hour, nil, false)

	conn := f.env.AdminConn(t)
	count := func() int {
		var n int
		if err := conn.QueryRow(context.Background(),
			`select count(*) from incidents where tenant_id = $1`, f.tenant.ID).Scan(&n); err != nil {
			t.Fatalf("count incidents: %v", err)
		}
		return n
	}
	before := count()
	if before == 0 {
		t.Fatal("the fixture opened no incident")
	}
	// Resolved, so the event behind it is a deletion candidate at all: an
	// event behind an OPEN incident is never purged, plan cap or not.
	f.resolveAll(t)

	f.sweeper().WithPlanCap(func(_ context.Context, id uuid.UUID) int {
		if id == f.tenant.ID {
			return 30
		}
		return 0
	}).Pass(context.Background())

	left := f.events(t)
	if left["sixty-days"] {
		t.Error("an event past the plan's 30 days survived the pass")
	}
	if !left["ten-days"] {
		t.Error("an event inside the plan's window was deleted")
	}
	if after := count(); after != before {
		t.Errorf("incidents %d -> %d: the plan cap must not delete the incident record", before, after)
	}
}

// resolveAll resolves every incident of the fixture's tenant.
func (f *fixture) resolveAll(t *testing.T) {
	t.Helper()
	incidents, err := f.db.ListIncidents(context.Background(), f.tenant.ID, "", 100)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	for _, i := range incidents {
		if _, err := f.db.ResolveIncidentBySystem(context.Background(), f.tenant.ID, i.ID, "false_positive"); err != nil {
			t.Fatalf("resolve incident: %v", err)
		}
	}
}

// A legal hold stops the whole tenant pass -- evidence, events, employee
// reports, incidents and the log lake -- and an open incident keeps the events
// behind it even without one. Released, the next pass deletes as before.
func TestALegalHoldAndAnOpenCaseStopTheSweep(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.ingest(t, "open-case", 500*24*time.Hour, []byte("sealed"), true)
	f.ingest(t, "loose", 500*24*time.Hour, []byte("sealed"), false)

	// No hold: the loose event goes, the one behind the open case stays with
	// its evidence.
	settings := SettingsFor(nil, f.tenant.ID)
	if _, err := f.sweeper().Tenant(ctx, f.tenant.ID, settings); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	left := f.events(t)
	if left["loose"] {
		t.Error("an expired event behind no incident survived")
	}
	if !left["open-case"] || !f.hasEvidence(t, "open-case") {
		t.Fatal("the event behind an open incident, or its evidence, was purged")
	}

	// Resolve the case and hold the tenant: nothing goes, lake included.
	f.resolveAll(t)
	admin, err := f.db.CreateUser(ctx, store.User{TenantID: f.tenant.ID, Email: "owner@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetLegalHold(ctx, f.tenant.ID, admin.ID, "docket 7"); err != nil {
		t.Fatal(err)
	}
	lakeCalls := 0
	// Pass covers every tenant in the shared database; only this one counts.
	sw := f.sweeper().WithLake(func(_ context.Context, id uuid.UUID, _ store.RetentionSettings) error {
		if id == f.tenant.ID {
			lakeCalls++
		}
		return nil
	})
	sw.Pass(ctx)
	if !f.events(t)["open-case"] || !f.hasEvidence(t, "open-case") {
		t.Fatal("a pass under a legal hold purged the held event or its evidence")
	}
	if lakeCalls != 0 {
		t.Errorf("the lake sweep ran %d times for a held tenant", lakeCalls)
	}

	// Released: the pass deletes as before.
	if _, err := f.db.ReleaseLegalHold(ctx, f.tenant.ID); err != nil {
		t.Fatal(err)
	}
	sw.Pass(ctx)
	if f.events(t)["open-case"] {
		t.Error("after the hold was released, the expired event behind a resolved incident survived")
	}
	if lakeCalls == 0 {
		t.Error("the lake sweep did not run after the hold was released")
	}
}
