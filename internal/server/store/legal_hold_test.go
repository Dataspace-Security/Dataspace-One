package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A legal hold and an open investigation both outrank the retention clock and
// DSAR erasure, for the incident AND the event data behind it. These tests drive
// every purge path and the erasure path against them, and the DSAR matcher's
// whole-identity rule.

// holdEvent ingests one event for actor at the given age and returns the
// incident it opened, if correlate asked for one.
func holdEvent(t *testing.T, tenant store.Tenant, device store.Device, id, actor string, age time.Duration, correlate bool) *uuid.UUID {
	t.Helper()
	res, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID:        id,
		DeviceID:       device.ID,
		OccurredAt:     time.Now().Add(-age),
		Channel:        "usb",
		Operation:      "write",
		ActorUser:      actor,
		ObjectPath:     `E:\` + id + ".csv",
		Label:          "restricted",
		Matches:        json.RawMessage(`{"aadhaar":{"count":3}}`),
		Verdict:        "block",
		Evidence:       []byte("sealed-match-bytes"),
		DedupeKey:      "hold-" + id + "-" + uuid.NewString(),
		CreateIncident: correlate,
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
	if correlate && res.IncidentID == nil {
		t.Fatalf("ingest %s opened no incident", id)
	}
	return res.IncidentID
}

func actorOf(t *testing.T, tenant store.Tenant, eventID string) string {
	t.Helper()
	var actor string
	if err := adminConn(t).QueryRow(context.Background(),
		`select coalesce(actor_user, '') from events where tenant_id = $1 and event_id = $2`,
		tenant.ID, eventID).Scan(&actor); err != nil {
		t.Fatalf("read actor of %s: %v", eventID, err)
	}
	return actor
}

func countFPReports(t *testing.T, tenant store.Tenant) int {
	t.Helper()
	var n int
	if err := adminConn(t).QueryRow(context.Background(),
		`select count(*) from false_positive_reports where tenant_id = $1`, tenant.ID).Scan(&n); err != nil {
		t.Fatalf("count reports: %v", err)
	}
	return n
}

func TestALegalHoldKeepsTheEventsBehindIncidentsFromPurgeAndErasure(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "HOLD-1")
	const subject = "samiran@bank.example"

	incident := *holdEvent(t, tenant, device, "held", subject, 500*24*time.Hour, true)
	holdEvent(t, tenant, device, "loose", subject, 500*24*time.Hour, false)
	subjectUser := newUser(t, tenant, subject)
	if _, err := testDB.AddIncidentNote(ctx, tenant.ID, incident, subjectUser, subject, "my own export"); err != nil {
		t.Fatalf("add note: %v", err)
	}
	for _, id := range []string{"held", "loose"} {
		if _, err := testDB.CreateFalsePositiveReport(ctx, tenant.ID, device.ID, id, nil,
			"my comment on "+id, time.Now().Add(-500*24*time.Hour)); err != nil {
			t.Fatalf("report %s: %v", id, err)
		}
	}
	// Resolved: without the hold, every row here is a deletion candidate.
	counsel := newUser(t, tenant, "counsel@bank.example")
	if err := testDB.ResolveIncident(ctx, tenant.ID, incident, "false_positive", counsel); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if _, err := testDB.SetLegalHold(ctx, tenant.ID, counsel, "docket 4471"); err != nil {
		t.Fatalf("set hold: %v", err)
	}

	evidenceCutoff := time.Now().Add(-90 * 24 * time.Hour)
	eventCutoff := time.Now().Add(-400 * 24 * time.Hour)
	for name, purge := range map[string]func() (int64, error){
		"evidence expiry": func() (int64, error) { return testDB.ExpireEvidenceBefore(ctx, tenant.ID, evidenceCutoff, 100) },
		"events purge":    func() (int64, error) { return testDB.PurgeEventsBefore(ctx, tenant.ID, eventCutoff, 100) },
		"employee reports purge": func() (int64, error) {
			return testDB.PurgeEmployeeReportsBefore(ctx, tenant.ID, eventCutoff, 100)
		},
		"incidents purge": func() (int64, error) { return testDB.PurgeIncidentsBefore(ctx, tenant.ID, eventCutoff, 100) },
	} {
		if n, err := purge(); err != nil || n != 0 {
			t.Errorf("%s under a legal hold touched %d rows (err %v), want 0", name, n, err)
		}
	}
	left := eventIDs(t, tenant)
	if !left["held"] || !left["loose"] {
		t.Fatalf("events purged under a hold: %v", left)
	}
	if !hasEvidence(t, tenant, "held") {
		t.Error("the evidence behind a held incident was expired")
	}
	if got := countFPReports(t, tenant); got != 2 {
		t.Errorf("%d employee reports left under a hold, want 2", got)
	}

	// Erasure under the hold: the incident, its note, the event behind it and
	// the report on that event are exempt; the rest is erased, and the request
	// does not fail.
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatalf("erase under a hold: %v", err)
	}
	if counts.Incidents != 0 || counts.IncidentNotes != 0 {
		t.Errorf("erasure under a hold rewrote %d incidents and %d notes, want 0", counts.Incidents, counts.IncidentNotes)
	}
	if counts.Events != 1 || counts.FalsePositiveReports != 1 {
		t.Errorf("erasure under a hold: events %d, reports %d; want 1 each (the event behind no incident)",
			counts.Events, counts.FalsePositiveReports)
	}
	w := counts.Withheld
	if w == nil {
		t.Fatal("erasure under a hold did not say anything was withheld")
	}
	if w.Reason != store.ErasureWithheldLegalHold || w.Incidents != 1 || w.IncidentNotes != 1 ||
		w.Events != 1 || w.FalsePositiveReports != 1 || w.HoldSince.IsZero() || w.Note == "" {
		t.Errorf("withheld = %+v", *w)
	}
	if got := actorOf(t, tenant, "held"); got != subject {
		t.Errorf("the event behind a held incident was rewritten to %q", got)
	}
	if got := actorOf(t, tenant, "loose"); got != store.ErasedPlaceholder {
		t.Errorf("the event behind no incident was not erased: %q", got)
	}
	var userRef, author string
	if err := adminConn(t).QueryRow(ctx, `select user_ref from incidents where id = $1`, incident).Scan(&userRef); err != nil {
		t.Fatal(err)
	}
	if err := adminConn(t).QueryRow(ctx, `select author_email from incident_notes where incident_id = $1`, incident).Scan(&author); err != nil {
		t.Fatal(err)
	}
	if userRef != subject || author != subject {
		t.Errorf("held incident rewritten: user_ref %q, note author %q", userRef, author)
	}

	// The erasure record says what was withheld and why, without the erased
	// identifier and without the hold's own reason text.
	var raw []byte
	if err := adminConn(t).QueryRow(ctx,
		`select withheld from dsar_erasures where tenant_id = $1`, tenant.ID).Scan(&raw); err != nil {
		t.Fatalf("read erasure record: %v", err)
	}
	var stored store.ErasureWithheld
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("withheld column %s: %v", raw, err)
	}
	if stored.Reason != store.ErasureWithheldLegalHold || stored.Incidents != 1 || stored.Events != 1 {
		t.Errorf("stored withheld = %+v", stored)
	}
	if bytes.Contains(raw, []byte(subject)) || bytes.Contains(raw, []byte("docket")) {
		t.Errorf("withheld record carries the identifier or the hold reason: %s", raw)
	}
	if rec := findSubject(t, tenant.ID, subject); len(rec.Erasures) != 1 || rec.Erasures[0].Withheld == nil {
		t.Errorf("a later export does not show what the hold withheld: %+v", rec.Erasures)
	}

	// Released: erasure finishes the job, and every purge proceeds as before.
	if _, err := testDB.ReleaseLegalHold(ctx, tenant.ID); err != nil {
		t.Fatal(err)
	}
	counts, err = testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Withheld != nil || counts.Incidents != 1 || counts.IncidentNotes != 1 || counts.Events != 1 {
		t.Errorf("erasure after release = %+v, want the held rows erased and nothing withheld", counts)
	}
	if n, err := testDB.ExpireEvidenceBefore(ctx, tenant.ID, evidenceCutoff, 100); err != nil || n != 2 {
		t.Errorf("evidence expiry after release: %d (err %v), want 2", n, err)
	}
	if n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, eventCutoff, 100); err != nil || n != 2 {
		t.Errorf("events purge after release: %d (err %v), want 2", n, err)
	}
	if n, err := testDB.PurgeEmployeeReportsBefore(ctx, tenant.ID, eventCutoff, 100); err != nil || n != 2 {
		t.Errorf("employee reports purge after release: %d (err %v), want 2", n, err)
	}
	if n, err := testDB.PurgeIncidentsBefore(ctx, tenant.ID, eventCutoff, 100); err != nil || n != 1 {
		t.Errorf("incidents purge after release: %d (err %v), want 1", n, err)
	}
}

func TestAnOpenIncidentKeepsTheEventsBehindIt(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "HOLD-2")

	incident := *holdEvent(t, tenant, device, "open-case", "samiran@bank.example", 500*24*time.Hour, true)
	holdEvent(t, tenant, device, "plain", "samiran@bank.example", 500*24*time.Hour, false)
	for _, id := range []string{"open-case", "plain"} {
		if _, err := testDB.CreateFalsePositiveReport(ctx, tenant.ID, device.ID, id, nil, "",
			time.Now().Add(-500*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	// No hold. The event behind no incident goes; the one behind the open
	// case keeps its row, its evidence and the employee's report on it.
	cutoff := time.Now().Add(-400 * 24 * time.Hour)
	if n, err := testDB.ExpireEvidenceBefore(ctx, tenant.ID, time.Now().Add(-90*24*time.Hour), 100); err != nil || n != 1 {
		t.Errorf("evidence expiry: %d (err %v), want 1", n, err)
	}
	if n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, cutoff, 100); err != nil || n != 1 {
		t.Errorf("events purge: %d (err %v), want 1", n, err)
	}
	if n, err := testDB.PurgeEmployeeReportsBefore(ctx, tenant.ID, cutoff, 100); err != nil || n != 1 {
		t.Errorf("employee reports purge: %d (err %v), want 1", n, err)
	}
	left := eventIDs(t, tenant)
	if !left["open-case"] || left["plain"] {
		t.Fatalf("events left = %v, want only the one behind the open incident", left)
	}
	if !hasEvidence(t, tenant, "open-case") {
		t.Error("the evidence behind an open incident was expired")
	}
	if got := countFPReports(t, tenant); got != 1 {
		t.Errorf("%d employee reports left, want the one on the open case", got)
	}

	// Resolved, it is an ordinary expired event.
	if _, err := testDB.ResolveIncidentBySystem(ctx, tenant.ID, incident, "false_positive"); err != nil {
		t.Fatal(err)
	}
	if n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, cutoff, 100); err != nil || n != 1 {
		t.Errorf("events purge after resolving: %d (err %v), want 1", n, err)
	}
}

// insertRemoteSession and insertCleanupTask put one row naming ref where the
// DSAR user-reference matcher looks (remote_sessions.local_user,
// cleanup_tasks.owner_ref).
func insertRemoteSession(t *testing.T, tenant store.Tenant, device store.Device, ref string) {
	t.Helper()
	if _, err := adminConn(t).Exec(context.Background(), `
		insert into remote_sessions (id, tenant_id, device_id, technician_email, reason, state, consent,
		                             local_user, expires_at, ended_at)
		values ($1, $2, $3, 'tech@alpha.example', 'support', 'ended', 'accepted', $4, now(), now())`,
		store.NewID(), tenant.ID, device.ID, ref); err != nil {
		t.Fatalf("insert remote session for %q: %v", ref, err)
	}
}

func insertCleanupTask(t *testing.T, tenant store.Tenant, device store.Device, ref string) {
	t.Helper()
	if _, err := adminConn(t).Exec(context.Background(), `
		insert into cleanup_tasks (id, tenant_id, device_id, path, action, status, owner_ref, link_nonce)
		values ($1, $2, $3, $4, 'delete', 'done', $5, '\x00'::bytea)`,
		store.NewID(), tenant.ID, device.ID, `C:\files\`+uuid.NewString(), ref); err != nil {
		t.Fatalf("insert cleanup task for %q: %v", ref, err)
	}
}

func refsIn(t *testing.T, tenant store.Tenant, query string) []string {
	t.Helper()
	rows, err := adminConn(t).Query(context.Background(), query, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func TestDSARMatchesTheWholeIdentityNotTheLocalPart(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-ID-1")

	refs := []string{"jdoe@acme.com", "JDoe@ACME.com", "jdoe@vendor.com", `OTHER\jdoe`, `ACME\jdoe`, "jdoe"}
	for _, ref := range refs {
		insertRemoteSession(t, tenant, device, ref)
		insertCleanupTask(t, tenant, device, ref)
	}
	holdEvent(t, tenant, device, "acme", "jdoe@acme.com", time.Hour, false)
	holdEvent(t, tenant, device, "vendor", "jdoe@vendor.com", time.Hour, false)
	holdEvent(t, tenant, device, "other", `OTHER\jdoe`, time.Hour, false)
	for _, detail := range []string{"settings edited by jdoe@acme.com.", "settings edited by xjdoe@acme.com",
		"settings edited by jdoe@vendor.com"} {
		if _, err := testDB.InsertTamperReport(ctx, tenant.ID, store.TamperReport{
			DeviceID: device.ID, Kind: "config_tampered", Detail: detail, OccurredAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}

	rec := findSubject(t, tenant.ID, "jdoe@acme.com")
	if len(rec.RemoteSessions) != 2 || len(rec.CleanupTasks) != 2 {
		t.Errorf("export for jdoe@acme.com found %d remote sessions and %d clean-up tasks, want 2 each "+
			"(the address, any case; never jdoe@vendor.com, OTHER\\jdoe or a bare jdoe)",
			len(rec.RemoteSessions), len(rec.CleanupTasks))
	}

	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, "jdoe@acme.com")
	if err != nil {
		t.Fatal(err)
	}
	if counts.RemoteSessions != 2 || counts.CleanupTasks != 2 || counts.Events != 1 || counts.TamperReports != 1 {
		t.Errorf("erasure counts = %+v, want 2 remote sessions, 2 clean-up tasks, 1 event, 1 tamper report", counts)
	}
	want := []string{`ACME\jdoe`, `OTHER\jdoe`, store.ErasedPlaceholder, store.ErasedPlaceholder, "jdoe", "jdoe@vendor.com"}
	sort.Strings(want)
	for name, q := range map[string]string{
		"remote sessions": `select local_user from remote_sessions where tenant_id = $1`,
		"clean-up tasks":  `select owner_ref from cleanup_tasks where tenant_id = $1`,
	} {
		if got := refsIn(t, tenant, q); !slices.Equal(got, want) {
			t.Errorf("%s after erasing jdoe@acme.com = %q, want %q", name, got, want)
		}
	}
	if got := actorOf(t, tenant, "acme"); got != store.ErasedPlaceholder {
		t.Errorf("jdoe@acme.com's event was not erased: %q", got)
	}
	if got := actorOf(t, tenant, "vendor"); got != "jdoe@vendor.com" {
		t.Errorf("jdoe@vendor.com's event was touched: %q", got)
	}
	if got := actorOf(t, tenant, "other"); got != `OTHER\jdoe` {
		t.Errorf("OTHER\\jdoe's event was touched: %q", got)
	}
	reports, err := testDB.ListTamperReports(ctx, tenant.ID, &device.ID, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	details := map[string]bool{}
	for _, r := range reports {
		details[r.Detail] = true
	}
	if !details["settings edited by [erased]."] || !details["settings edited by xjdoe@acme.com"] ||
		!details["settings edited by jdoe@vendor.com"] {
		t.Errorf("tamper report details after erasure = %v", details)
	}

	// A logon name is matched whole too, any case: ACME\jdoe, never OTHER\jdoe.
	counts, err = testDB.EraseSubjectData(ctx, tenant.ID, `acme\jdoe`)
	if err != nil {
		t.Fatal(err)
	}
	if counts.RemoteSessions != 1 || counts.CleanupTasks != 1 {
		t.Errorf("erasing acme\\jdoe: %+v, want 1 remote session and 1 clean-up task", counts)
	}
	if got := refsIn(t, tenant, `select local_user from remote_sessions where tenant_id = $1 and local_user like 'OTHER%'`); len(got) != 1 {
		t.Errorf("OTHER\\jdoe was erased by a request for ACME\\jdoe")
	}
}
