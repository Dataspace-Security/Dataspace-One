package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// seedIncident stores one event carrying evidence and returns the incident it
// produced, plus the event id.
//
// Goes through IngestEvent, the same call the agent API uses, so the row under
// test is shaped exactly like a real one -- including the correlation and the
// evidence column, which is the thing these tests are about.
func seedIncident(t *testing.T, f *fixture, tenant store.Tenant, evidence []byte) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}

	result, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser:  "priya@alpha.example",
		ObjectPath: `C:\customers.csv`,
		Label:      "RESTRICTED",
		Verdict:    "block", Enforced: true,
		Evidence:       evidence,
		DedupeKey:      "triage-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 72, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID, result.EventUUID
}

// --- Evidence: the grant beyond tenancy -----------------------------------

// TestEvidenceRequiresTheGrant is the point of the whole feature.
//
// may_view_evidence was carried from the database through sessions and OIDC
// into the console's session object and gated nothing at all. A control that
// appears everywhere and enforces nowhere is worse than no control, because
// anyone reading the code concludes it is enforced.
func TestEvidenceRequiresTheGrant(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA, []byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":3}]`))

	// The admin fixture user does not hold the grant.
	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a principal without may_view_evidence (body %s)",
			rec.Code, rec.Body)
	}
	if body := rec.Body.String(); containsMasked(body) {
		t.Errorf("the refusal leaked evidence: %s", body)
	}
}

func TestEvidenceIsReturnedToAGrantHolder(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA, []byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":3}]`))

	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body)
	}

	var items []struct {
		Detector string `json:"detector"`
		Redacted string `json:"redacted"`
		Count    int    `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	if len(items) != 1 || items[0].Detector != "aadhaar" || items[0].Count != 3 {
		t.Fatalf("evidence = %+v, want one aadhaar entry with count 3", items)
	}
	if items[0].Redacted != "XXXXXXXX9012" {
		t.Errorf("redacted = %q, want the mask as stored", items[0].Redacted)
	}

	// This is the one per-user-gated response in the product; an intermediary
	// caching it would hand it to the next reader.
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// TestEvidenceReadsAreAudited, including the refusals. "Who looked at evidence,
// and when" is the question this record exists to answer, and a log that keeps
// only the successful attempts answers a different and less useful one.
func TestEvidenceReadsAreAudited(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA, []byte(`[{"detector":"pan","redacted":"XXXXXX1234","count":1}]`))

	f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a")          // denied
	f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence") // allowed

	conn := f.env.AdminConn(t)
	for _, want := range []struct{ action, actor string }{
		{"evidence.denied", "admin@alpha.example"},
		{"evidence.view", "evidence@alpha.example"},
	} {
		var count int
		if err := conn.QueryRow(context.Background(), `
			select count(*) from audit_log
			where tenant_id = $1 and action = $2 and actor_email = $3 and target_id = $4`,
			f.tenantA.ID, want.action, want.actor, eventID.String()).Scan(&count); err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if count != 1 {
			t.Errorf("%s by %s appears %d times in the audit log, want 1", want.action, want.actor, count)
		}
	}
}

// TestEvidenceDoesNotCrossTenants. The grant is not a way around RLS: a holder
// in one tenant sees nothing in another.
func TestEvidenceDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA, []byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":1}]`))

	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-b")
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 403 or 404 — tenant B must not read tenant A's evidence", rec.Code)
	}
	if containsMasked(rec.Body.String()) {
		t.Errorf("tenant B received evidence: %s", rec.Body.String())
	}
}

// TestEventWithNoEvidenceIs404, not an empty success. "Nothing was captured"
// and "here is nothing" read identically to a client and mean different things.
func TestEventWithNoEvidenceIs404(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when no evidence was captured", rec.Code)
	}
}

func containsMasked(s string) bool {
	return len(s) > 0 && (contains(s, "XXXX") || contains(s, "redacted"))
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

// --- Triage ---------------------------------------------------------------

func TestAssigningAnIncidentStartsInvestigation(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	users, err := f.env.DB.ListUsers(context.Background(), f.tenantA.ID)
	if err != nil || len(users) == 0 {
		t.Fatalf("list users: %v", err)
	}

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/assign", "token-a",
		map[string]any{"assigned_to": users[0].ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign = %d, body %s", rec.Code, rec.Body)
	}

	got := incidentByID(t, f, f.tenantA, incidentID)
	if got.AssignedTo == nil || *got.AssignedTo != users[0].ID {
		t.Errorf("assigned_to = %v, want %v", got.AssignedTo, users[0].ID)
	}
	if got.Status != "investigating" {
		t.Errorf("status = %q, want investigating — an owned incident that still "+
			"reads new is a queue that lies to the next analyst", got.Status)
	}
	if got.AssignedEmail == "" {
		t.Error("the incident list does not carry the assignee's email, so the console cannot show who owns it")
	}
}

// TestResolvingRecordsWhoClosedItSeparately. Overwriting assigned_to with the
// resolver is what the old statement did, and it destroyed the record of who
// had been investigating.
func TestResolvingRecordsWhoClosedItSeparately(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	users, _ := f.env.DB.ListUsers(context.Background(), f.tenantA.ID)
	var analyst store.User
	for _, u := range users {
		if u.Role == "analyst" {
			analyst = u
		}
	}
	if analyst.ID == uuid.Nil {
		t.Fatal("the fixture has no analyst to assign to")
	}

	if rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/assign", "token-a",
		map[string]any{"assigned_to": analyst.ID}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d", rec.Code)
	}
	// A different person closes it.
	if rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/resolve", "token-a",
		map[string]any{"resolution": "true_positive"}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d, body %s", rec.Code, rec.Body)
	}

	got := incidentByID(t, f, f.tenantA, incidentID)
	if got.AssignedTo == nil || *got.AssignedTo != analyst.ID {
		t.Errorf("assigned_to = %v after resolution, want the analyst who was investigating", got.AssignedTo)
	}
	if got.ResolvedEmail != "admin@alpha.example" {
		t.Errorf("resolved_email = %q, want the admin who closed it", got.ResolvedEmail)
	}
	if got.ResolvedAt == nil {
		t.Error("resolved_at was not recorded")
	}
}

// TestStatusEndpointCannotResolve. Closing a case requires a resolution, and a
// status field that could reach resolved with resolution null would make every
// false-positive-rate figure in the compliance reporting wrong.
func TestStatusEndpointCannotResolve(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/status", "token-a",
		map[string]any{"status": "resolved"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 when trying to resolve through the status endpoint", rec.Code)
	}
}

// TestReopeningClearsTheResolution. A reopened incident that keeps its old
// resolution is counted as closed by the reporting and open by the analyst.
func TestReopeningClearsTheResolution(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/resolve", "token-a",
		map[string]any{"resolution": "false_positive"})
	if rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/status", "token-a",
		map[string]any{"status": "investigating"}); rec.Code != http.StatusOK {
		t.Fatalf("reopen = %d, body %s", rec.Code, rec.Body)
	}

	got := incidentByID(t, f, f.tenantA, incidentID)
	if got.Status != "investigating" {
		t.Errorf("status = %q, want investigating", got.Status)
	}
	if got.Resolution != nil {
		t.Errorf("resolution = %q, want it cleared on reopen", *got.Resolution)
	}
	if got.ResolvedAt != nil {
		t.Error("resolved_at survived a reopen")
	}
}

func TestNotesAreAppendOnlyAndAttributed(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/notes", "token-a-analyst",
		map[string]any{"body": "Confirmed with the user; this was an approved vendor transfer."})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add note = %d, body %s", rec.Code, rec.Body)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/incidents/"+incidentID.String()+"/notes", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list notes = %d", rec.Code)
	}
	var body struct {
		Notes []store.IncidentNote `json:"notes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Notes) != 1 {
		t.Fatalf("got %d notes, want 1", len(body.Notes))
	}
	if body.Notes[0].AuthorEmail != "analyst@alpha.example" {
		t.Errorf("author = %q, want the analyst who wrote it", body.Notes[0].AuthorEmail)
	}

	// The app role holds insert and select and nothing else, so a note cannot
	// be rewritten after the fact even by the account that wrote it.
	conn := f.env.AdminConn(t)
	var canUpdate bool
	if err := conn.QueryRow(context.Background(), `
		select has_table_privilege('dlp_app', 'incident_notes', 'UPDATE')`).Scan(&canUpdate); err != nil {
		t.Fatal(err)
	}
	if canUpdate {
		t.Error("dlp_app can UPDATE incident_notes; an investigation note that can be " +
			"rewritten is worth nothing in the review it exists for")
	}
}

func TestEmptyNoteIsRejected(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	for _, body := range []string{"", "   ", "\n\t "} {
		rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/notes", "token-a",
			map[string]any{"body": body})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q = %d, want 400", body, rec.Code)
		}
	}
}

// A note on an incident the tenant does not have answered 500: the foreign
// key refused the insert and the handler reported a server fault. It is a 404,
// and the same 404 whether the incident never existed or is another tenant's.
func TestNoteOnAMissingIncidentIs404(t *testing.T) {
	f := newFixture(t)
	foreign, _ := seedIncident(t, f, f.tenantB, nil)

	for name, id := range map[string]string{
		"never existed":    "00000000-0000-7000-8000-000000000000",
		"another tenant's": foreign.String(),
	} {
		rec := f.postJSON(t, "/api/v1/incidents/"+id+"/notes", "token-a",
			map[string]any{"body": "looked into this"})
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404: %s", name, rec.Code, rec.Body)
		}
	}
}

// A NUL byte in free text -- a note body here, the same on six search and
// export endpoints -- reached PostgreSQL, which refuses it, and came back as a
// 500 "internal error". It is the caller's input: 400.
func TestATextWithANulByteIs400(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/notes", "token-a",
		map[string]any{"body": "before\u0000after"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
	}
}

// The limit is 8000 characters, and was counted in bytes: 3,000 Devanagari
// letters (9,000 bytes) were refused as "over 8000".
func TestANoteLimitCountsCharactersNotBytes(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	url := "/api/v1/incidents/" + incidentID.String() + "/notes"

	devanagari := strings.Repeat("\u0928", 3000)
	if rec := f.postJSON(t, url, "token-a", map[string]any{"body": devanagari}); rec.Code != http.StatusCreated {
		t.Fatalf("3,000 characters = %d, want 201: %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, url, "token-a", map[string]any{"body": strings.Repeat("a", 8001)}); rec.Code != http.StatusBadRequest {
		t.Errorf("8,001 characters = %d, want 400", rec.Code)
	}
}

// API answers are per-person: no-store, and no content sniffing.
func TestAPIAnswersAreNotCacheableAndNotSniffed(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/incidents", "token-a")
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestAuditorsCannotTriage. An auditor's job is reviewing whether cases were
// handled properly, which they cannot do if they are also handling them.
func TestAuditorsCannotTriage(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	base := "/api/v1/incidents/" + incidentID.String()

	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{base + "/assign", map[string]any{"assigned_to": nil}},
		{base + "/status", map[string]any{"status": "investigating"}},
		{base + "/notes", map[string]any{"body": "looks fine to me"}},
		{base + "/resolve", map[string]any{"resolution": "false_positive"}},
	} {
		if rec := f.postJSON(t, tc.path, "token-a-auditor", tc.body); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s as auditor = %d, want 403", tc.path, rec.Code)
		}
	}

	// And they can still read everything, which is the other half of the role.
	if rec := f.do(t, http.MethodGet, base+"/notes", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("GET notes as auditor = %d, want 200", rec.Code)
	}
}

// TestAssigningToAForeignUserIsRejected. RLS means another tenant's user id does
// not resolve, so this must read as a bad request rather than surfacing a
// foreign-key violation as a 500 -- and must certainly not succeed.
func TestAssigningToAForeignUserIsRejected(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	usersB, err := f.env.DB.ListUsers(context.Background(), f.tenantB.ID)
	if err != nil || len(usersB) == 0 {
		t.Fatalf("list tenant B users: %v", err)
	}

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/assign", "token-a",
		map[string]any{"assigned_to": usersB[0].ID})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a user in another tenant", rec.Code)
	}

	if got := incidentByID(t, f, f.tenantA, incidentID); got.AssignedTo != nil {
		t.Errorf("the incident was assigned to %v anyway", got.AssignedTo)
	}
}

func incidentByID(t *testing.T, f *fixture, tenant store.Tenant, id uuid.UUID) store.Incident {
	t.Helper()
	incidents, err := f.env.DB.ListIncidents(context.Background(), tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	for _, i := range incidents {
		if i.ID == id {
			return i
		}
	}
	t.Fatalf("incident %s not found", id)
	return store.Incident{}
}

// --- SLA and escalation -----------------------------------------------------

// seedOverdueIncident ingests a high-severity event that occurred ten hours
// ago, whose four-hour SLA has therefore already passed. Goes through
// IngestEvent -- the RLS-subject app connection every real request uses --
// rather than AdminConn, which this file's own incidentByID-adjacent helpers
// never use to write fixtures: state written with RLS bypassed would not
// exercise the write path being tested.
func seedOverdueIncident(t *testing.T, f *fixture, tenant store.Tenant) uuid.UUID {
	t.Helper()
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}

	result, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now().Add(-10 * time.Hour),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      "overdue-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}

// TestIncidentListCarriesSLAFields proves the wire format, not just the store
// struct: handleListIncidents marshals store.Incident directly with no
// separate DTO, so this is the test that would catch a json tag typo or a
// forgotten field the store-level tests cannot see.
func TestIncidentListCarriesSLAFields(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/incidents", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	var body struct {
		Incidents []struct {
			ID          string  `json:"id"`
			SLADueAt    *string `json:"sla_due_at"`
			EscalatedAt *string `json:"escalated_at"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	var found bool
	for _, inc := range body.Incidents {
		if inc.ID != incidentID.String() {
			continue
		}
		found = true
		if inc.SLADueAt == nil {
			t.Error("sla_due_at is absent from the incident list response")
		}
		if inc.EscalatedAt != nil {
			t.Error("escalated_at is set on a freshly created incident")
		}
	}
	if !found {
		t.Fatalf("seeded incident %s not in the response", incidentID)
	}
}

// TestSummaryCountsOverdueIncidents: the dashboard tile reads incidents_overdue
// straight off GetSummary, so this is the end-to-end proof that a genuinely
// overdue incident moves it and a fresh one does not.
func TestSummaryCountsOverdueIncidents(t *testing.T) {
	f := newFixture(t)

	seedIncident(t, f, f.tenantA, nil) // fresh, well inside its SLA

	rec := f.do(t, http.MethodGet, "/api/v1/summary", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var before struct {
		IncidentsOverdue int `json:"incidents_overdue"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if before.IncidentsOverdue != 0 {
		t.Fatalf("incidents_overdue = %d before any incident could be overdue", before.IncidentsOverdue)
	}

	seedOverdueIncident(t, f, f.tenantA)

	rec = f.do(t, http.MethodGet, "/api/v1/summary", "token-a")
	var after struct {
		IncidentsOverdue int `json:"incidents_overdue"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &after); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if after.IncidentsOverdue != 1 {
		t.Errorf("incidents_overdue = %d, want 1", after.IncidentsOverdue)
	}
}

// An incident is work for someone who can act on it. An auditor reads and
// changes nothing, and a suspended member cannot sign in: handing either the
// case would leave it owned and untouched, looking handled.
func TestAnIncidentGoesOnlyToSomeoneWhoCanWorkIt(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	path := "/api/v1/incidents/" + incidentID.String() + "/assign"

	auditor, err := f.env.DB.UserByEmail(ctx, f.tenantA.ID, "auditor@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	rec := f.postJSON(t, path, "token-a", map[string]any{"assigned_to": auditor.ID})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("assign to an auditor = %d %s, want 400", rec.Code, rec.Body)
	}

	analyst, err := f.env.DB.UserByEmail(ctx, f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.SetUserDisabled(ctx, f.tenantA.ID, analyst.ID, true); err != nil {
		t.Fatal(err)
	}
	rec = f.postJSON(t, path, "token-a", map[string]any{"assigned_to": analyst.ID})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("assign to a suspended member = %d %s, want 400", rec.Code, rec.Body)
	}

	if err := f.env.DB.SetUserDisabled(ctx, f.tenantA.ID, analyst.ID, false); err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, path, "token-a", map[string]any{"assigned_to": analyst.ID}); rec.Code != http.StatusOK {
		t.Fatalf("assign to an active analyst = %d %s, want 200", rec.Code, rec.Body)
	}
}

// The incident dialog named the device by a UUID fragment, because the
// incident carried only the id. The hostname is what a person knows.
func TestIncidentListCarriesTheDeviceHostname(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/incidents", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var body struct {
		Incidents []struct {
			ID       string `json:"id"`
			Hostname string `json:"hostname"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, inc := range body.Incidents {
		if inc.ID == incidentID.String() {
			if inc.Hostname == "" {
				t.Error("the incident does not carry its device's hostname")
			}
			return
		}
	}
	t.Fatalf("seeded incident %s not in the response", incidentID)
}

// Listing the notes of an incident that does not exist, or that belongs to
// another tenant, is a 404 like every other incident route -- not a 200 with an
// empty list that cannot be told from "no notes yet".
func TestListingNotesOfAnUnknownIncidentIs404(t *testing.T) {
	f := newFixture(t)
	mine, _ := seedIncident(t, f, f.tenantA, nil)
	theirs, _ := seedIncident(t, f, f.tenantB, nil)

	if rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+mine.String()+"/notes", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("an incident with no notes = %d, want 200", rec.Code)
	}
	for name, id := range map[string]string{
		"nonexistent":      uuid.NewString(),
		"another tenant's": theirs.String(),
	} {
		if rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+id+"/notes", "token-a"); rec.Code != http.StatusNotFound {
			t.Errorf("notes of a %s incident = %d, want 404", name, rec.Code)
		}
	}
}
