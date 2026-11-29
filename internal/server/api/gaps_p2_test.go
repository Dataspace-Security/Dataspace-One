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

// The p2 package: the single-incident read (G6), the grouped and totalled
// event page (GA12), the CSV export (GA13), "Not sensitive?" (GA14), event
// context (GA15) and record numbers (GA16).

// seedRun ingests n identical USB copies of one file, step apart, into one
// incident (same dedupe key), and returns the incident and the event UUIDs.
func seedRun(t *testing.T, f *fixture, tenant store.Tenant, start time.Time, step time.Duration,
	n int, path, verdict, dedupe string) (uuid.UUID, []uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	var incident uuid.UUID
	var events []uuid.UUID
	for i := 0; i < n; i++ {
		res, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: devices[0].ID,
			OccurredAt: start.Add(time.Duration(i) * step),
			Channel:    "usb", Operation: "file_copy",
			ActorUser:  "ravi.k@alpha.example",
			ObjectPath: `C:\Users\ravi\` + path, ObjectSize: int64(1000 + i),
			DestinationKind: "removable", DestinationDetail: "SanDisk Ultra",
			DestinationAccount: "personal",
			Label:              "RESTRICTED",
			Matches:            json.RawMessage(`{"aadhaar":{"count":412,"confidence":0.9}}`),
			Verdict:            verdict, Enforced: false,
			Justification:  map[bool]string{true: "month-end", false: ""}[verdict == "justify"],
			DedupeKey:      dedupe,
			Severity:       "high",
			CreateIncident: true,
		}, func(int) (int, json.RawMessage) {
			return 73, json.RawMessage(`[{"name":"label","points":35,"reason":"data classified RESTRICTED"},` +
				`{"name":"channel","points":38,"reason":"moved over usb"}]`)
		})
		if err != nil {
			t.Fatalf("ingest: %v", err)
		}
		if res.IncidentID != nil {
			incident = *res.IncidentID
		}
		events = append(events, res.EventUUID)
	}
	return incident, events
}

func (f *fixture) groups(t *testing.T, token, query string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/events/groups?"+query, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET groups?%s: %d %s", query, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func TestEventGroupsFoldRepeatsByGapNotClockHour(t *testing.T) {
	f := newFixture(t)
	// Six copies two minutes apart that straddle a clock hour (10:52 to
	// 11:02): one burst, one group of six -- the client-side clock-hour fold
	// split exactly this into ×1 and ×5 (RA1).
	base := time.Now().Add(-6 * time.Hour).Truncate(time.Hour).Add(52 * time.Minute)
	seedRun(t, f, f.tenantA, base, 2*time.Minute, 6, "kyc-batch-07.xlsx", "block", "kyc")
	// The same file again two hours later is a different burst.
	seedRun(t, f, f.tenantA, base.Add(3*time.Hour), time.Minute, 1, "kyc-batch-07.xlsx", "block", "kyc")
	// Another file, warned, with a reason.
	seedRun(t, f, f.tenantA, base.Add(time.Hour), time.Minute, 2, "payroll.xlsx", "justify", "pay")

	body := f.groups(t, "token-a", "group=1&limit=25")
	if got := body["total_events"].(float64); got != 9 {
		t.Errorf("total_events = %v, want 9", got)
	}
	if got := body["total_groups"].(float64); got != 3 {
		t.Errorf("total_groups = %v, want 3 (one burst of six, a later one, the payroll pair)", got)
	}
	var six map[string]any
	for _, g := range body["groups"].([]any) {
		g := g.(map[string]any)
		if g["count"].(float64) == 6 {
			six = g
		}
	}
	if six == nil {
		t.Fatalf("no group of six in %v", body["groups"])
	}
	if occ := six["occurrences"].([]any); len(occ) != 6 {
		t.Errorf("occurrences = %d, want 6", len(occ))
	}
	ev := six["event"].(map[string]any)
	if ev["object_size"].(float64) != 1005 || ev["destination_account"] != "personal" {
		t.Errorf("GA15 context missing: object_size=%v destination_account=%v", ev["object_size"], ev["destination_account"])
	}

	counts := body["counts"].(map[string]any)
	if counts["blocked_enforced"].(float64) != 0 {
		t.Errorf("blocked_enforced = %v, want 0 (every device here only monitors)", counts["blocked_enforced"])
	}
	if counts["blocked"].(float64) != 7 || counts["warned"].(float64) != 2 || counts["justified"].(float64) != 2 {
		t.Errorf("counts = %v, want blocked 7, warned 2, justified 2", counts)
	}
	if counts["by_channel"].(map[string]any)["usb"].(float64) != 9 {
		t.Errorf("by_channel = %v", counts["by_channel"])
	}

	// Unfolded, every event is its own group and the totals agree.
	flat := f.groups(t, "token-a", "group=0&limit=4")
	if flat["total_groups"].(float64) != 9 || len(flat["groups"].([]any)) != 4 {
		t.Errorf("group=0: total_groups=%v page=%d, want 9 and 4", flat["total_groups"], len(flat["groups"].([]any)))
	}
	// The last page holds the remainder.
	last := f.groups(t, "token-a", "group=0&limit=4&offset=8")
	if len(last["groups"].([]any)) != 1 {
		t.Errorf("offset=8 returned %d groups, want 1", len(last["groups"].([]any)))
	}
}

func TestEventGroupsMultiValueVerdictAndIsolation(t *testing.T) {
	f := newFixture(t)
	base := time.Now().Add(-3 * time.Hour)
	seedRun(t, f, f.tenantA, base, time.Minute, 2, "a.xlsx", "block", "a")
	seedRun(t, f, f.tenantA, base, time.Minute, 1, "b.xlsx", "warn", "b")
	seedRun(t, f, f.tenantA, base, time.Minute, 1, "c.xlsx", "log", "c")

	body := f.groups(t, "token-a", "verdict=block,warn")
	if body["total_events"].(float64) != 3 {
		t.Errorf("verdict=block,warn matched %v events, want 3", body["total_events"])
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/events/groups?verdict=block,bogus", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown verdict in a list = %d, want 400", rec.Code)
	}
	// Tenant B sees none of tenant A's events or totals.
	other := f.groups(t, "token-b", "")
	if other["total_events"].(float64) != 0 || len(other["groups"].([]any)) != 0 {
		t.Errorf("tenant B saw %v events", other["total_events"])
	}
}

func TestEventsExportIsCSVAuditedAndRoleGated(t *testing.T) {
	f := newFixture(t)
	seedRun(t, f, f.tenantA, time.Now().Add(-time.Hour), time.Minute, 3, "cmd.xlsx", "block", "x")

	rec := f.do(t, http.MethodGet, "/api/v1/events/export.csv?channel=usb", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor export = %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q", ct)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("export has %d lines, want a header and 3 rows:\n%s", len(lines), rec.Body)
	}
	if !strings.Contains(lines[1], "aadhaar ×412") || !strings.Contains(lines[1], "personal") {
		t.Errorf("row lacks the match summary or account: %s", lines[1])
	}
	if got := f.auditActions(t, f.tenantA.ID, "events.export"); len(got) != 1 {
		t.Errorf("events.export audit entries = %d, want 1", len(got))
	}
	// Tenant B's export of the same filters is empty.
	recB := f.do(t, http.MethodGet, "/api/v1/events/export.csv?channel=usb", "token-b")
	if n := len(strings.Split(strings.TrimSpace(recB.Body.String()), "\n")); recB.Code != http.StatusOK || n != 1 {
		t.Errorf("tenant B export = %d with %d lines, want 200 with the header only", recB.Code, n)
	}
}

func TestNotSensitiveFeedback(t *testing.T) {
	f := newFixture(t)
	_, events := seedRun(t, f, f.tenantA, time.Now().Add(-time.Hour), time.Minute, 1, "a.xlsx", "block", "fb")
	path := "/api/v1/events/" + events[0].String() + "/feedback"

	if rec := f.postJSON(t, path, "token-a-auditor", map[string]any{"not_sensitive": true}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor report = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"not_sensitive": true, "detector": "pan"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a detector the event did not match = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", map[string]any{"not_sensitive": true}); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reporting tenant A's event = %d, want 404", rec.Code)
	}
	rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"not_sensitive": true, "note": "test data"})
	if rec.Code != http.StatusOK {
		t.Fatalf("analyst report = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["detector"]; got != "aadhaar" {
		t.Errorf("detector = %v, want the event's own aadhaar", got)
	}
	// Reporting again replaces, it does not count twice.
	f.postJSON(t, path, "token-a-analyst", map[string]any{"not_sensitive": true})
	if got := f.auditActions(t, f.tenantA.ID, "event.not_sensitive"); len(got) != 2 {
		t.Errorf("audit entries = %d, want 2", len(got))
	}

	body := f.groups(t, "token-a-analyst", "")
	g := body["groups"].([]any)[0].(map[string]any)
	ns, _ := g["not_sensitive"].(map[string]any)
	if ns == nil || ns["count"].(float64) != 1 || ns["mine"] != true {
		t.Errorf("not_sensitive = %v, want count 1 and mine", g["not_sensitive"])
	}
	// Detect live test N4: the detector the caller's report names comes back,
	// so a reload says "Reported: Aadhaar not sensitive", not just "Reported".
	if ns != nil && ns["my_detector"] != "aadhaar" {
		t.Errorf("my_detector = %v, want aadhaar", ns["my_detector"])
	}
	if other := f.groups(t, "token-a", "")["groups"].([]any)[0].(map[string]any)["not_sensitive"].(map[string]any); other["mine"] == true || other["my_detector"] != nil {
		t.Errorf("another person's view = %v, want neither mine nor a detector", other)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/event-feedback/summary", "token-a-auditor")
	sum := decode(t, rec.Body)["detectors"].([]any)
	if len(sum) != 1 || sum[0].(map[string]any)["reports"].(float64) != 1 {
		t.Errorf("summary = %v", sum)
	}
	recB := f.do(t, http.MethodGet, "/api/v1/event-feedback/summary", "token-b")
	if got := decode(t, recB.Body)["detectors"].([]any); len(got) != 0 {
		t.Errorf("tenant B summary = %v, want none", got)
	}

	if rec := f.do(t, http.MethodDelete, path, "token-a-analyst"); rec.Code != http.StatusOK {
		t.Errorf("withdraw = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, path, "token-a-analyst"); rec.Code != http.StatusNotFound {
		t.Errorf("withdrawing twice = %d, want 404", rec.Code)
	}
}

func TestGetIncidentTimelineAndNumbers(t *testing.T) {
	f := newFixture(t)
	start := time.Now().Add(-50 * time.Hour)
	incident, _ := seedRun(t, f, f.tenantA, start, 2*time.Minute, 4, "branch-ledger.xlsx", "block", "inc-1")
	second, _ := seedRun(t, f, f.tenantA, start.Add(time.Hour), time.Minute, 1, "other.xlsx", "block", "inc-2")

	// Assign, note, investigate: each must appear on the story.
	users, _ := f.env.DB.ListUsers(context.Background(), f.tenantA.ID)
	var analyst string
	for _, u := range users {
		if u.Email == "analyst@alpha.example" {
			analyst = u.ID.String()
		}
	}
	base := "/api/v1/incidents/" + incident.String()
	if rec := f.postJSON(t, base+"/assign", "token-a", map[string]any{"assigned_to": analyst}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, base+"/notes", "token-a-analyst", map[string]any{"body": "Called the branch."}); rec.Code != http.StatusCreated {
		t.Fatalf("note = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, base+"/status", "token-a-analyst", map[string]any{"status": "investigating"}); rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	rec := f.do(t, http.MethodGet, base, "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET incident = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	inc := body["incident"].(map[string]any)
	if inc["number"].(float64) != 1 {
		t.Errorf("first incident number = %v, want 1", inc["number"])
	}
	if inc["event_count"].(float64) != 4 {
		t.Errorf("event_count = %v", inc["event_count"])
	}
	// The queue's sentence source: the top event in brief.
	sum, _ := inc["summary"].(map[string]any)
	if sum == nil || sum["destination_kind"] != "removable" || sum["destination_account"] != "personal" ||
		!strings.HasSuffix(sum["object_path"].(string), "branch-ledger.xlsx") {
		t.Errorf("summary = %v", inc["summary"])
	}
	kinds := []string{}
	var events map[string]any
	for _, it := range body["timeline"].([]any) {
		it := it.(map[string]any)
		kinds = append(kinds, it["kind"].(string))
		if it["kind"] == "events" {
			events = it
		}
		if it["kind"] == "assigned" && it["assignee"] != "analyst@alpha.example" {
			t.Errorf("assigned to %v, want the analyst's email", it["assignee"])
		}
	}
	want := []string{"events", "opened", "sla_passed", "assigned", "note", "status"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Errorf("timeline kinds = %v, want %v (oldest first)", kinds, want)
	}
	if events == nil || events["count"].(float64) != 4 || len(events["occurrences"].([]any)) != 4 {
		t.Errorf("the four copies should fold into one run of four: %v", events)
	}
	if why, _ := body["why"].([]any); len(why) != 2 {
		t.Errorf("why = %v, want the top event's two factors", body["why"])
	}
	if rel := body["related"].([]any); len(rel) != 1 || rel[0].(map[string]any)["id"] != second.String() {
		t.Errorf("related = %v, want the other incident of the same person", rel)
	}
	if body["same_person_others"].(float64) != 1 {
		t.Errorf("same_person_others = %v", body["same_person_others"])
	}

	// The second incident took the next number: a burst of four took one.
	rec2 := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents/"+second.String(), "token-a").Body)
	if n := rec2["incident"].(map[string]any)["number"].(float64); n != 2 {
		t.Errorf("second incident number = %v, want 2", n)
	}
	// Tenant B: not found, and its own numbering starts at 1.
	if rec := f.do(t, http.MethodGet, base, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reading tenant A's incident = %d, want 404", rec.Code)
	}
	b, _ := seedRun(t, f, f.tenantB, start, time.Minute, 1, "b.xlsx", "block", "inc-b")
	recB := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents/"+b.String(), "token-b").Body)
	if n := recB["incident"].(map[string]any)["number"].(float64); n != 1 {
		t.Errorf("tenant B's first incident number = %v, want 1", n)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents/not-a-uuid", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed id = %d, want 400", rec.Code)
	}
}

func TestApprovalRequestsAreNumbered(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devices, _ := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	first, err := f.env.DB.CreateApprovalRequest(ctx, f.tenantA.ID, devices[0].ID, "k1", "browser", "vikram.p", "upload")
	if err != nil {
		t.Fatal(err)
	}
	// A retry of the same pending request is the same request and number.
	if _, err := f.env.DB.CreateApprovalRequest(ctx, f.tenantA.ID, devices[0].ID, "k1", "browser", "vikram.p", "upload"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateApprovalRequest(ctx, f.tenantA.ID, devices[0].ID, "k2", "browser", "vikram.p", "upload"); err != nil {
		t.Fatal(err)
	}
	got, err := f.env.DB.GetApprovalRequest(ctx, f.tenantA.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 1 {
		t.Errorf("first request number = %d, want 1", got.Number)
	}
	pending, _ := f.env.DB.ListPendingApprovals(ctx, f.tenantA.ID, 10)
	if len(pending) != 2 || pending[1].Number != 2 {
		t.Errorf("pending = %+v, want numbers 1 and 2 (the retry took none)", pending)
	}
}

// TestStoredBlockFactorIsReworded: an event scored before the scorer knew
// about Monitor mode says "operation was blocked"; on a monitored event the
// API shows "would have been blocked" (RA8), points unchanged.
func TestStoredBlockFactorIsReworded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devices, _ := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if _, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "file_copy", Verdict: "block", Enforced: false,
		Matches: json.RawMessage(`{}`), DedupeKey: "old", Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) {
		return 5, json.RawMessage(`[{"name":"enforcement","points":5,"reason":"operation was blocked"}]`)
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ := f.listEvents(t, "")
	factors := rows[0]["risk_factors"].([]any)
	if r := factors[0].(map[string]any)["reason"]; r != "would have been blocked" {
		t.Errorf("reason = %v, want would have been blocked", r)
	}
}
