package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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

	// Erasure under the hold keeps everything of the person's, the event
	// behind no incident and the report on it included, and the request does
	// not fail. (TestALegalHoldKeepsEverythingOfTheSubjectFromErasure covers
	// every table erasure reaches.)
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatalf("erase under a hold: %v", err)
	}
	if counts.Incidents != 0 || counts.IncidentNotes != 0 || counts.Events != 0 || counts.FalsePositiveReports != 0 {
		t.Errorf("erasure under a hold changed rows: %+v, want none", counts)
	}
	w := counts.Withheld
	if w == nil {
		t.Fatal("erasure under a hold did not say anything was withheld")
	}
	if w.Reason != store.ErasureWithheldLegalHold || w.Incidents != 1 || w.IncidentNotes != 1 ||
		w.Events != 2 || w.FalsePositiveReports != 2 || w.HoldSince.IsZero() || w.Note == "" {
		t.Errorf("withheld = %+v", *w)
	}
	for _, id := range []string{"held", "loose"} {
		if got := actorOf(t, tenant, id); got != subject {
			t.Errorf("event %q was rewritten to %q under a hold", id, got)
		}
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
	if stored.Reason != store.ErasureWithheldLegalHold || stored.Incidents != 1 || stored.Events != 2 {
		t.Errorf("stored withheld = %+v", stored)
	}
	if bytes.Contains(raw, []byte(subject)) || bytes.Contains(raw, []byte("docket")) {
		t.Errorf("withheld record carries the identifier or the hold reason: %s", raw)
	}
	if rec := findSubject(t, tenant.ID, subject); len(rec.Erasures) != 1 || rec.Erasures[0].Withheld == nil {
		t.Errorf("a later export does not show what the hold withheld: %+v", rec.Erasures)
	}

	// Released: a new erasure request erases it all, and every purge proceeds
	// as before.
	if _, err := testDB.ReleaseLegalHold(ctx, tenant.ID); err != nil {
		t.Fatal(err)
	}
	counts, err = testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Withheld != nil || counts.Incidents != 1 || counts.IncidentNotes != 1 || counts.Events != 2 ||
		counts.FalsePositiveReports != 2 {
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

// seedEveryErasureCategory puts one or more rows naming subject in every
// table DSAR erasure reaches, and returns how many per category (named as in
// ErasedCounts' JSON).
func seedEveryErasureCategory(t *testing.T, tenant store.Tenant, subject string) map[string]int {
	t.Helper()
	ctx := context.Background()
	device := enrollTestDevice(t, tenant, "HOLD-ALL-"+uuid.NewString())
	incident := *holdEvent(t, tenant, device, "linked", subject, time.Hour, true)
	holdEvent(t, tenant, device, "unlinked", subject, time.Hour, false)
	for _, id := range []string{"linked", "unlinked"} {
		if _, err := testDB.CreateFalsePositiveReport(ctx, tenant.ID, device.ID, id, nil,
			"my comment on "+id, time.Now()); err != nil {
			t.Fatalf("report %s: %v", id, err)
		}
	}
	if _, err := testDB.AddIncidentNote(ctx, tenant.ID, incident, newUser(t, tenant, subject), subject, "a note"); err != nil {
		t.Fatalf("add note: %v", err)
	}
	if _, err := testDB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"hold-all-"+uuid.NewString(), "browser_upload", subject, "need to send the file"); err != nil {
		t.Fatalf("create approval request: %v", err)
	}
	if _, err := adminConn(t).Exec(ctx, `
		insert into exception_grants (id, tenant_id, device_id, policy_id, source, code_seq, actor_user, duration, expires_at)
		values (gen_random_uuid(), $1, $2, gen_random_uuid(), 'offline_code', 1, $3, '1d', now() + interval '1 day')`,
		tenant.ID, device.ID, subject); err != nil {
		t.Fatalf("seed exception grant: %v", err)
	}
	pol, err := testDB.CreatePolicy(ctx, store.Policy{TenantID: tenant.ID, Name: "hold-all", Enabled: true, Severity: "high", EvalOrder: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, opened, err := testDB.OpenEscalation(ctx, tenant.ID,
		store.RepeatCandidate{PolicyID: pol.ID, ActorUser: subject, Count: 3}, time.Now()); err != nil || !opened {
		t.Fatalf("open escalation: %v %v", opened, err)
	}
	if _, err := testDB.InsertTamperReport(ctx, tenant.ID, store.TamperReport{
		DeviceID: device.ID, Kind: "config_tampered", Detail: "settings edited by " + subject, OccurredAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	insertCleanupTask(t, tenant, device, subject)
	insertRemoteSession(t, tenant, device, subject)
	return map[string]int{
		"events": 2, "incidents": 1, "incident_notes": 1, "approval_requests": 1, "exception_grants": 1,
		"false_positive_reports": 2, "adaptive_escalations": 1, "tamper_reports": 1, "cleanup_tasks": 1,
		"remote_sessions": 1,
	}
}

// rowsNamingSubject counts, per category, the rows that still name subject
// (for employee reports: that still carry the comment the person wrote).
func rowsNamingSubject(t *testing.T, tenant store.Tenant, subject string) map[string]int {
	t.Helper()
	// One connection, closed on return: adminConn's are only closed at test
	// cleanup, and a shared test server runs out of them.
	conn, err := pgx.Connect(context.Background(), env.AdminURL)
	if err != nil {
		t.Fatalf("connect as superuser: %v", err)
	}
	defer conn.Close(context.Background())
	out := map[string]int{}
	for key, q := range map[string]string{
		"events":            `select count(*) from events where tenant_id = $1 and actor_user = $2`,
		"incidents":         `select count(*) from incidents where tenant_id = $1 and user_ref = $2`,
		"incident_notes":    `select count(*) from incident_notes where tenant_id = $1 and author_email = $2`,
		"approval_requests": `select count(*) from approval_requests where tenant_id = $1 and actor_user = $2`,
		"exception_grants":  `select count(*) from exception_grants where tenant_id = $1 and actor_user = $2`,
		"false_positive_reports": `select count(*) from false_positive_reports
			where tenant_id = $1 and comment like 'my comment on %' and $2::text <> ''`,
		"adaptive_escalations": `select count(*) from adaptive_escalations where tenant_id = $1 and actor_user = $2`,
		"tamper_reports":       `select count(*) from device_tamper_reports where tenant_id = $1 and strpos(detail, $2) > 0`,
		"cleanup_tasks":        `select count(*) from cleanup_tasks where tenant_id = $1 and owner_ref = $2`,
		"remote_sessions":      `select count(*) from remote_sessions where tenant_id = $1 and local_user = $2`,
	} {
		var n int
		if err := conn.QueryRow(context.Background(), q, tenant.ID, subject).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", key, err)
		}
		out[key] = n
	}
	return out
}

func erasedMap(c store.ErasedCounts) map[string]int {
	return map[string]int{
		"events": c.Events, "incidents": c.Incidents, "incident_notes": c.IncidentNotes,
		"approval_requests": c.ApprovalRequests, "exception_grants": c.ExceptionGrants,
		"false_positive_reports": c.FalsePositiveReports, "adaptive_escalations": c.AdaptiveEscalations,
		"tamper_reports": c.TamperReports, "cleanup_tasks": c.CleanupTasks, "remote_sessions": c.RemoteSessions,
	}
}

func withheldMap(w store.ErasureWithheld) map[string]int {
	return map[string]int{
		"events": w.Events, "incidents": w.Incidents, "incident_notes": w.IncidentNotes,
		"approval_requests": w.ApprovalRequests, "exception_grants": w.ExceptionGrants,
		"false_positive_reports": w.FalsePositiveReports, "adaptive_escalations": w.AdaptiveEscalations,
		"tamper_reports": w.TamperReports, "cleanup_tasks": w.CleanupTasks, "remote_sessions": w.RemoteSessions,
	}
}

func zeroed(m map[string]int) map[string]int {
	out := map[string]int{}
	for k := range m {
		out[k] = 0
	}
	return out
}

// TestALegalHoldKeepsEverythingOfTheSubjectFromErasure: while a hold is in
// force, erasure erases nothing of the person's in any table it reaches --
// events not linked to an incident, approval requests and exception grants
// included -- and the record lists every category it kept, with counts and
// reason legal_hold. Without a hold the same data is erased, and after the
// hold is released a new request erases it.
func TestALegalHoldKeepsEverythingOfTheSubjectFromErasure(t *testing.T) {
	ctx := context.Background()
	const subject = "rhea@bank.example"

	// Without a hold: every category is erased, nothing is withheld.
	free := newTenant(t, "free")
	want := seedEveryErasureCategory(t, free, subject)
	if got := rowsNamingSubject(t, free, subject); !maps.Equal(got, want) {
		t.Fatalf("seeded rows = %v, want %v", got, want)
	}
	counts, err := testDB.EraseSubjectData(ctx, free.ID, subject)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Withheld != nil || !maps.Equal(erasedMap(counts), want) {
		t.Errorf("erasure without a hold = %v (withheld %+v), want %v", erasedMap(counts), counts.Withheld, want)
	}
	if got := rowsNamingSubject(t, free, subject); !maps.Equal(got, zeroed(want)) {
		t.Errorf("rows still naming the subject after erasure without a hold: %v", got)
	}

	// Under a hold: nothing changes, and the record says what was kept.
	tenant := newTenant(t, "held")
	seedEveryErasureCategory(t, tenant, subject)
	if got := rowsNamingSubject(t, tenant, subject); !maps.Equal(got, want) {
		t.Fatalf("seeded rows in the held tenant = %v, want %v", got, want)
	}
	counsel := newUser(t, tenant, "counsel@bank.example")
	hold, err := testDB.SetLegalHold(ctx, tenant.ID, counsel, "docket 5512")
	if err != nil {
		t.Fatal(err)
	}
	counts, err = testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatalf("erase under a hold: %v", err)
	}
	if got := erasedMap(counts); !maps.Equal(got, zeroed(want)) {
		t.Errorf("erasure under a hold changed rows: %v", got)
	}
	if counts.Withheld == nil {
		t.Fatal("erasure under a hold recorded nothing withheld")
	}
	if got := withheldMap(*counts.Withheld); !maps.Equal(got, want) {
		t.Errorf("withheld = %v, want %v", got, want)
	}
	if counts.Withheld.Reason != store.ErasureWithheldLegalHold || !counts.Withheld.HoldSince.Equal(hold.HeldAt) {
		t.Errorf("withheld reason %q since %v, want legal_hold since %v",
			counts.Withheld.Reason, counts.Withheld.HoldSince, hold.HeldAt)
	}
	if got := rowsNamingSubject(t, tenant, subject); !maps.Equal(got, want) {
		t.Errorf("rows naming the subject after erasure under a hold = %v, want %v (all kept)", got, want)
	}

	var raw, countsRaw []byte
	if err := adminConn(t).QueryRow(ctx,
		`select withheld, counts from dsar_erasures where tenant_id = $1`, tenant.ID).Scan(&raw, &countsRaw); err != nil {
		t.Fatalf("read erasure record: %v", err)
	}
	var stored map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("withheld column %s: %v", raw, err)
	}
	if stored["reason"] != "legal_hold" || stored["hold_since"] == nil || stored["note"] == "" {
		t.Errorf("stored withheld = %s", raw)
	}
	for key, n := range want {
		if stored[key] != float64(n) {
			t.Errorf("stored withheld %s = %v, want %d", key, stored[key], n)
		}
	}
	if bytes.Contains(raw, []byte(subject)) || bytes.Contains(raw, []byte("docket")) {
		t.Errorf("withheld record carries the identifier or the hold reason: %s", raw)
	}
	var storedCounts map[string]int
	if err := json.Unmarshal(countsRaw, &storedCounts); err != nil {
		t.Fatal(err)
	}
	for key, n := range storedCounts {
		if n != 0 {
			t.Errorf("the record says %d %s were erased under a hold", n, key)
		}
	}
	if rec := findSubject(t, tenant.ID, subject); len(rec.Erasures) != 1 || rec.Erasures[0].Withheld == nil ||
		rec.Erasures[0].Withheld.ApprovalRequests != 1 {
		t.Errorf("a later export does not show what the hold kept: %+v", rec.Erasures)
	}

	// Released: the release itself erases nothing; a new request erases
	// everything.
	if _, err := testDB.ReleaseLegalHold(ctx, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if got := rowsNamingSubject(t, tenant, subject); !maps.Equal(got, want) {
		t.Errorf("releasing the hold changed rows naming the subject: %v", got)
	}
	counts, err = testDB.EraseSubjectDataBy(ctx, tenant.ID, subject, &counsel)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Withheld != nil || !maps.Equal(erasedMap(counts), want) {
		t.Errorf("erasure after release = %v (withheld %+v), want %v", erasedMap(counts), counts.Withheld, want)
	}
	if got := rowsNamingSubject(t, tenant, subject); !maps.Equal(got, zeroed(want)) {
		t.Errorf("rows still naming the subject after erasure after release: %v", got)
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
