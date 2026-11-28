package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Retention deletes data that has outlived the tenant's policy. These tests are
// about the two things that make that safe rather than reckless: that it deletes
// what it should and nothing else, and that the floors stopping a catastrophic
// setting are enforced by the database rather than by the handler above it.

func ageEvent(t *testing.T, tenant store.Tenant, device store.Device, id string, age time.Duration, evidence []byte) {
	t.Helper()
	ageEventInto(t, tenant, device, id, age, evidence, false)
}

// ageEventInto ingests one event at a chosen age. correlate asks for the
// incident, which most of these tests do not want -- an incident per event would
// make the event assertions depend on correlation behaviour that is tested
// elsewhere.
func ageEventInto(t *testing.T, tenant store.Tenant, device store.Device, id string, age time.Duration, evidence []byte, correlate bool) {
	t.Helper()
	_, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID:        id,
		DeviceID:       device.ID,
		OccurredAt:     time.Now().Add(-age),
		Channel:        "usb",
		Operation:      "write",
		ActorUser:      "samiran@bank.example",
		ObjectPath:     `E:\` + id + ".csv",
		Label:          "restricted",
		Matches:        json.RawMessage(`{"aadhaar":{"count":3}}`),
		Verdict:        "block",
		Evidence:       evidence,
		CreateIncident: correlate,
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func eventIDs(t *testing.T, tenant store.Tenant) map[string]bool {
	t.Helper()
	rows, err := testDB.ListEvents(context.Background(), tenant.ID, store.EventFilter{Limit: 500})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	out := map[string]bool{}
	for _, e := range rows {
		out[e.EventID] = true
	}
	return out
}

func TestPurgeDeletesOnlyEventsPastTheCutoff(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-1")

	ageEvent(t, tenant, device, "ancient", 500*24*time.Hour, nil)
	ageEvent(t, tenant, device, "old", 401*24*time.Hour, nil)
	// One hour on the young side of the line. The boundary is where an
	// off-by-one in the predicate would take a month of somebody's history.
	ageEvent(t, tenant, device, "justyoung", 399*24*time.Hour-time.Hour, nil)
	ageEvent(t, tenant, device, "recent", time.Hour, nil)

	cutoff := time.Now().Add(-400 * 24 * time.Hour)
	n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, cutoff, 1000)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n != 2 {
		t.Fatalf("deleted %d events, want 2", n)
	}

	left := eventIDs(t, tenant)
	for _, id := range []string{"justyoung", "recent"} {
		if !left[id] {
			t.Errorf("%s was deleted and should not have been", id)
		}
	}
	for _, id := range []string{"ancient", "old"} {
		if left[id] {
			t.Errorf("%s survived the purge", id)
		}
	}
}

func TestPurgeLeavesOtherTenantsAlone(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "alpha")
	beta := newTenant(t, "beta")
	alphaDev := enrollTestDevice(t, alpha, "RET-A")
	betaDev := enrollTestDevice(t, beta, "RET-B")

	ageEvent(t, alpha, alphaDev, "alpha-old", 500*24*time.Hour, nil)
	ageEvent(t, beta, betaDev, "beta-old", 500*24*time.Hour, nil)

	// The purge runs through the system role with RLS bypassed, which is what
	// makes a missing tenant predicate a fleet-wide deletion rather than a
	// query that returns nothing. That is the whole risk of this function.
	if _, err := testDB.PurgeEventsBefore(ctx, alpha.ID, time.Now().Add(-400*24*time.Hour), 1000); err != nil {
		t.Fatalf("purge: %v", err)
	}

	if eventIDs(t, alpha)["alpha-old"] {
		t.Error("alpha's old event survived its own purge")
	}
	if !eventIDs(t, beta)["beta-old"] {
		t.Fatal("beta's event was deleted by alpha's retention sweep")
	}
}

func TestPurgeHonoursTheBatchLimit(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-2")

	for i := range 5 {
		ageEvent(t, tenant, device, "batch-"+string(rune('a'+i)), time.Duration(500+i)*24*time.Hour, nil)
	}

	cutoff := time.Now().Add(-400 * 24 * time.Hour)
	n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, cutoff, 2)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n != 2 {
		t.Fatalf("first batch deleted %d, want 2", n)
	}
	if got := len(eventIDs(t, tenant)); got != 3 {
		t.Fatalf("%d events left after one batch, want 3", got)
	}
}

func TestPurgeTakesTheOldestFirst(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-3")

	// Ingested newest-first so that insertion order cannot be what makes the
	// assertion pass. A batch that took an arbitrary subset would leave the
	// oldest rows on disk indefinitely while appearing to make progress.
	ageEvent(t, tenant, device, "newer", 410*24*time.Hour, nil)
	ageEvent(t, tenant, device, "older", 900*24*time.Hour, nil)

	if _, err := testDB.PurgeEventsBefore(ctx, tenant.ID, time.Now().Add(-400*24*time.Hour), 1); err != nil {
		t.Fatalf("purge: %v", err)
	}

	left := eventIDs(t, tenant)
	if left["older"] {
		t.Error("the oldest event was not the one deleted")
	}
	if !left["newer"] {
		t.Error("the newer event was deleted before the older one")
	}
}

func TestExpiringEvidenceKeepsTheEvent(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-4")

	ageEvent(t, tenant, device, "stale-evidence", 120*24*time.Hour, []byte("sealed-match-bytes"))
	ageEvent(t, tenant, device, "fresh-evidence", 10*24*time.Hour, []byte("sealed-match-bytes"))

	n, err := testDB.ExpireEvidenceBefore(ctx, tenant.ID, time.Now().Add(-90*24*time.Hour), 1000)
	if err != nil {
		t.Fatalf("expire evidence: %v", err)
	}
	if n != 1 {
		t.Fatalf("expired %d, want 1", n)
	}

	// The row survives. That is the entire reason evidence has its own shorter
	// window rather than being deleted with the event: the record that a match
	// happened is what the reports and the risk history are built from, and only
	// the sensitive bytes need to go early.
	left := eventIDs(t, tenant)
	if !left["stale-evidence"] {
		t.Fatal("expiring evidence deleted the event row")
	}

	if hasEvidence(t, tenant, "stale-evidence") {
		t.Error("evidence past its window is still stored")
	}
	if !hasEvidence(t, tenant, "fresh-evidence") {
		t.Error("evidence inside its window was destroyed")
	}
}

func hasEvidence(t *testing.T, tenant store.Tenant, eventID string) bool {
	t.Helper()
	conn := adminConn(t)
	var present bool
	err := conn.QueryRow(context.Background(),
		`select evidence is not null from events where tenant_id = $1 and event_id = $2`,
		tenant.ID, eventID).Scan(&present)
	if err != nil {
		t.Fatalf("read evidence flag for %s: %v", eventID, err)
	}
	return present
}

func TestPurgingAnIncidentTakesItsNotes(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-5")

	// Ingest produces the incident; correlation gives it a last_seen from the
	// event, which is what the purge matches on.
	ageEventInto(t, tenant, device, "incident-source", 500*24*time.Hour, nil, true)

	incidents, err := testDB.ListIncidents(ctx, tenant.ID, "", 10)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	if len(incidents) != 1 {
		t.Fatalf("got %d incidents, want 1", len(incidents))
	}

	user := newUser(t, tenant, "analyst@bank.example")
	if _, err := testDB.AddIncidentNote(ctx, tenant.ID, incidents[0].ID, user, "analyst@bank.example",
		"Confirmed with the branch; genuine transfer."); err != nil {
		t.Fatalf("add note: %v", err)
	}

	n, err := testDB.PurgeIncidentsBefore(ctx, tenant.ID, time.Now().Add(-7*365*24*time.Hour), 100)
	if err != nil {
		t.Fatalf("purge incidents: %v", err)
	}
	if n != 0 {
		t.Fatalf("a 500-day-old incident was deleted against a 7-year window (deleted %d)", n)
	}

	// An open incident is not a deletion candidate, whatever its age: the sweep
	// may only take cases that are finished. Resolve it first, and the open
	// case is still safe.
	if _, err = testDB.PurgeIncidentsBefore(ctx, tenant.ID, time.Now().Add(-400*24*time.Hour), 100); err != nil {
		t.Fatalf("purge incidents: %v", err)
	}
	if got := countNotes(t, tenant); got != 1 {
		t.Fatalf("an open incident was destroyed before it was resolved (%d notes remain, want 1)", got)
	}
	if err = testDB.ResolveIncident(ctx, tenant.ID, incidents[0].ID, "false_positive", user); err != nil {
		t.Fatalf("resolve incident: %v", err)
	}

	// Now with a window it actually exceeds.
	n, err = testDB.PurgeIncidentsBefore(ctx, tenant.ID, time.Now().Add(-400*24*time.Hour), 100)
	if err != nil {
		t.Fatalf("purge incidents: %v", err)
	}
	if n != 1 {
		t.Fatalf("deleted %d incidents, want 1", n)
	}

	// The notes go with it, by cascade. incident_notes is append-only by grant
	// -- no handler can delete one -- and this is the single path that removes
	// any, so it is asserted rather than assumed. The grant exists to stop a
	// note being rewritten, not to make an expired investigation immortal.
	if got := countNotes(t, tenant); got != 0 {
		t.Errorf("%d notes survived their incident", got)
	}
}

func TestALegalHoldFreezesIncidentDeletion(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-6")
	ageEventInto(t, tenant, device, "hold-source", 500*24*time.Hour, nil, true)

	incidents, err := testDB.ListIncidents(ctx, tenant.ID, "", 10)
	if err != nil || len(incidents) != 1 {
		t.Fatalf("want 1 incident, got %d (%v)", len(incidents), err)
	}
	user := newUser(t, tenant, "counsel@bank.example")

	// An open case is never a deletion candidate on its own, whatever its age:
	// the sweep may only take cases that are finished.
	cutoff := time.Now().Add(-400 * 24 * time.Hour)
	if n, err := testDB.PurgeIncidentsBefore(ctx, tenant.ID, cutoff, 100); err != nil || n != 0 {
		t.Fatalf("an open incident was purged (deleted %d, err %v), want 0", n, err)
	}
	if err := testDB.ResolveIncident(ctx, tenant.ID, incidents[0].ID, "false_positive", user); err != nil {
		t.Fatalf("resolve incident: %v", err)
	}

	// Now the case is deletable -- and a hold is the only thing that stops it.
	// Set the hold; the purge, whatever its window, matches no row.
	hold, err := testDB.SetLegalHold(ctx, tenant.ID, user, "regulator request, docket 2291")
	if err != nil {
		t.Fatalf("set hold: %v", err)
	}
	if hold.Reason != "regulator request, docket 2291" || hold.HeldBy == nil || *hold.HeldBy != user {
		t.Errorf("hold = %+v", hold)
	}
	if n, err := testDB.PurgeIncidentsBefore(ctx, tenant.ID, cutoff, 100); err != nil || n != 0 {
		t.Fatalf("with a hold in force the purge deleted %d incidents (err %v), want 0", n, err)
	}

	// A second hold for the same tenant refreshes rather than stacks.
	if _, err := testDB.SetLegalHold(ctx, tenant.ID, user, "docket 2291, renewed"); err != nil {
		t.Fatalf("renew hold: %v", err)
	}
	if got, err := testDB.GetLegalHold(ctx, tenant.ID); err != nil || got.Reason != "docket 2291, renewed" {
		t.Fatalf("renewed hold = %+v (%v)", got, err)
	}

	// Release it; the purge can delete again.
	if removed, err := testDB.ReleaseLegalHold(ctx, tenant.ID); err != nil || !removed {
		t.Fatalf("release hold: removed %v (err %v)", removed, err)
	}
	if _, err := testDB.GetLegalHold(ctx, tenant.ID); !errors.Is(err, store.ErrNoLegalHold) {
		t.Errorf("after release, GetLegalHold gave %v, want ErrNoLegalHold", err)
	}
	n, err := testDB.PurgeIncidentsBefore(ctx, tenant.ID, cutoff, 100)
	if err != nil {
		t.Fatalf("purge after release: %v", err)
	}
	if n != 1 {
		t.Errorf("the resolved incident still survives after the hold was released (deleted %d, want 1)", n)
	}
}

func countNotes(t *testing.T, tenant store.Tenant) int {
	t.Helper()
	conn := adminConn(t)
	var n int
	if err := conn.QueryRow(context.Background(),
		`select count(*) from incident_notes where tenant_id = $1`, tenant.ID).Scan(&n); err != nil {
		t.Fatalf("count notes: %v", err)
	}
	return n
}

func newUser(t *testing.T, tenant store.Tenant, email string) uuid.UUID {
	t.Helper()
	conn := adminConn(t)
	id := store.NewID()
	if _, err := conn.Exec(context.Background(),
		`insert into users (id, tenant_id, email, role) values ($1, $2, $3, 'analyst')`,
		id, tenant.ID, email); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return id
}

func TestRetentionSettingsRoundTrip(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	if _, err := testDB.RetentionSettingsFor(ctx, tenant.ID); !errors.Is(err, store.ErrNoRetentionSettings) {
		t.Fatalf("a tenant with no row gave %v, want ErrNoRetentionSettings", err)
	}

	user := newUser(t, tenant, "admin@bank.example")
	saved, err := testDB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: tenant.ID, EventDays: 90, EvidenceDays: 30, IncidentDays: 365,
		UpdatedBy: &user,
	})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if saved.EventDays != 90 || saved.EvidenceDays != 30 || saved.IncidentDays != 365 {
		t.Fatalf("saved %+v", saved)
	}

	read, err := testDB.RetentionSettingsFor(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if read.EventDays != 90 || read.UpdatedBy == nil || *read.UpdatedBy != user {
		t.Fatalf("read back %+v", read)
	}
	// UpdatedBy is a raw id, which answers nothing on its own -- resolved to
	// an email the same way Device.RetiredByEmail and Incident's own
	// AssignedEmail/ResolvedEmail already are. Checked on both the upsert's
	// own return value and the separate read, since only the read used to be
	// covered by anything before UpdatedByEmail existed.
	if saved.UpdatedByEmail != "admin@bank.example" {
		t.Errorf("PutRetentionSettings UpdatedByEmail = %q, want admin@bank.example", saved.UpdatedByEmail)
	}
	if read.UpdatedByEmail != "admin@bank.example" {
		t.Errorf("RetentionSettingsFor UpdatedByEmail = %q, want admin@bank.example", read.UpdatedByEmail)
	}

	// Upsert, not a second row.
	if _, err := testDB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: tenant.ID, EventDays: 120, EvidenceDays: 30, IncidentDays: 365,
	}); err != nil {
		t.Fatalf("second put: %v", err)
	}
	read, err = testDB.RetentionSettingsFor(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if read.EventDays != 120 {
		t.Fatalf("upsert did not replace: %+v", read)
	}
	// updated_by is part of the upsert, so a change made by nobody must not keep
	// the last person's name against it.
	if read.UpdatedBy != nil {
		t.Errorf("updated_by survived an update that did not set it: %v", *read.UpdatedBy)
	}
	if read.UpdatedByEmail != "" {
		t.Errorf("UpdatedByEmail = %q for an update recorded with no actor, want empty", read.UpdatedByEmail)
	}
}

// The floors are check constraints, not handler validation, because the handler
// is not the only thing that writes here: a migration, a support script, or an
// operator with psql all hit the constraint. Each case below is a value the API
// would reject, submitted straight to the database.
func TestTheDatabaseRefusesRetentionBelowTheFloor(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	for _, tc := range []struct {
		name                      string
		event, evidence, incident int
	}{
		{"event retention below 30 days", 29, 10, 365},
		{"event retention beyond ten years", 3651, 90, 365},
		{"evidence retention of zero days", 400, 0, 365},
		{"incident retention below 30 days", 400, 90, 29},
		{"evidence outliving the event it sits on", 90, 120, 365},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := testDB.PutRetentionSettings(ctx, store.RetentionSettings{
				TenantID: tenant.ID, EventDays: tc.event,
				EvidenceDays: tc.evidence, IncidentDays: tc.incident,
			})
			if err == nil {
				t.Fatal("the database accepted it")
			}
		})
	}
}

func TestRetentionSettingsCannotBeDeleted(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	if _, err := testDB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: tenant.ID, EventDays: 60, EvidenceDays: 30, IncidentDays: 365,
	}); err != nil {
		t.Fatalf("put: %v", err)
	}

	// Deleting the row is not "reset to defaults"; it silently lengthens
	// retention back to whatever the shipped default is, past a ceiling the
	// tenant chose, with nothing in the audit log that reads like a change.
	// Revoked from both application roles, so this is the app role trying.
	for _, role := range []string{"dlp_app", "dlp_system"} {
		conn := adminConn(t)
		if _, err := conn.Exec(ctx, `set role `+role); err != nil {
			t.Fatalf("set role %s: %v", role, err)
		}
		_, err := conn.Exec(ctx, `delete from retention_settings where tenant_id = $1`, tenant.ID)
		if err == nil {
			t.Errorf("%s was allowed to delete retention settings", role)
		}
		if _, err := conn.Exec(ctx, `reset role`); err != nil {
			t.Fatalf("reset role: %v", err)
		}
	}
}

func TestOldestAgesReportWhatIsHeld(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RET-6")

	for _, probe := range []func() (time.Duration, error){
		func() (time.Duration, error) { return testDB.OldestEvidenceAge(ctx, tenant.ID) },
		func() (time.Duration, error) { return testDB.OldestIncidentAge(ctx, tenant.ID) },
	} {
		age, err := probe()
		if err != nil {
			t.Fatalf("probe on an empty tenant: %v", err)
		}
		if age != 0 {
			t.Fatalf("an empty tenant reported %v, want 0", age)
		}
	}

	ageEvent(t, tenant, device, "with-evidence", 200*24*time.Hour, []byte("sealed"))
	ageEvent(t, tenant, device, "without-evidence", 300*24*time.Hour, nil)

	// 300 days old but carries no evidence, so the evidence age is the 200-day
	// row. Conflating the two would report evidence we do not hold.
	age, err := testDB.OldestEvidenceAge(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("oldest evidence: %v", err)
	}
	if days := int(age.Hours() / 24); days != 200 {
		t.Errorf("oldest evidence is %d days, want 200", days)
	}
}
