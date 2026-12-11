package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// countAudit and lastAuditDetail read the table rather than an endpoint: the
// question is what was persisted, not what a handler chose to render. auditRows
// in siem_test.go answers "does this string appear anywhere in the trail"; these
// two answer "how many, and what exactly did the last one say".
func (f *fixture) countAudit(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from audit_log where tenant_id = $1 and action = $2`,
		f.tenantA.ID, action).Scan(&n); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	return n
}

func (f *fixture) lastAuditDetail(t *testing.T, action string) map[string]any {
	t.Helper()
	var raw string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select detail from audit_log
		where tenant_id = $1 and action = $2
		order by seq desc limit 1`, f.tenantA.ID, action).Scan(&raw); err != nil {
		t.Fatalf("read the last audit entry: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode audit detail %q: %v", raw, err)
	}
	return out
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// The retention settings endpoint. Two things matter here beyond the usual
// plumbing: that changing a window is admin-only and leaves a record, because
// shortening it destroys evidence; and that a partial body is a partial change,
// because a console form that edits one field must not silently reset the other
// two to whatever it last read.

func retentionOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	settings, ok := body["retention"].(map[string]any)
	if !ok {
		t.Fatalf("no retention object in the response: %v", body)
	}
	return settings
}

func TestRetentionDefaultsAreServedBeforeAnythingIsSet(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	settings := retentionOf(t, body)

	if got := settings["event_days"].(float64); int(got) != retention.Defaults.EventDays {
		t.Errorf("event_days is %v, want the shipped default %d", got, retention.Defaults.EventDays)
	}
	// The flag is the honest part: a tenant that has never chosen is told the
	// numbers are ours, not shown values that look deliberate.
	if is, _ := settings["is_default"].(bool); !is {
		t.Error("a tenant with no settings row is not told these are the defaults")
	}

	// The floors, so the console can label the field instead of letting the
	// administrator discover them by being refused.
	limits, ok := body["limits"].(map[string]any)
	if !ok {
		t.Fatalf("no limits in the response: %v", body)
	}
	if got := limits["min_event_days"].(float64); int(got) != retention.MinEventDays {
		t.Errorf("min_event_days is %v, want %d", got, retention.MinEventDays)
	}

	// What is not swept. A page listing three classes invites the reader to
	// assume it lists all of them, and the audit log is the one somebody will
	// assume is covered.
	notSwept, ok := body["not_swept"].([]any)
	if !ok || len(notSwept) == 0 {
		t.Fatal("the response does not say what retention does not cover")
	}
}

func TestChangingRetentionRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	change := map[string]any{"event_days": 60, "reason": "test: shorten the window"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", tc.token, change)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}

	// The auditor can read it even though they cannot change it. Reading how
	// long a vendor keeps your data is that role's whole purpose.
	if rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("the auditor cannot read retention settings: %d", rec.Code)
	}
}

func TestAPartialBodyIsAPartialChange(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 200, "evidence_days": 30, "incident_days": 900, "reason": "test: shorten the window"})
	if rec.Code != http.StatusOK {
		t.Fatalf("initial set: %d %s", rec.Code, rec.Body)
	}

	// One field only. The other two must survive untouched.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"evidence_days": 14, "reason": "test: shorten the window"})
	if rec.Code != http.StatusOK {
		t.Fatalf("partial set: %d %s", rec.Code, rec.Body)
	}

	settings := retentionOf(t, decode(t, rec.Body))
	if got := int(settings["evidence_days"].(float64)); got != 14 {
		t.Errorf("evidence_days is %d, want 14", got)
	}
	if got := int(settings["event_days"].(float64)); got != 200 {
		t.Errorf("event_days was reset to %d by a body that did not mention it", got)
	}
	if got := int(settings["incident_days"].(float64)); got != 900 {
		t.Errorf("incident_days was reset to %d by a body that did not mention it", got)
	}
}

func TestRetentionBelowTheFloorIsRefusedWithAReason(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
		says string
	}{
		{"events below the floor", map[string]any{"event_days": 5}, "event retention"},
		// Both named in one body, and they contradict each other. Naming only
		// the event window is a different case: see the clamp test below.
		{"evidence outliving the event", map[string]any{"event_days": 60, "evidence_days": 90}, "evidence"},
		{"beyond ten years", map[string]any{"incident_days": 4000}, "incident retention"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			// A constraint violation surfaced raw tells an administrator nothing
			// they can act on. The message has to name the field.
			if msg := decode(t, rec.Body)["error"]; msg == nil ||
				!containsFold(msg.(string), tc.says) {
				t.Errorf("error %q does not say which field is wrong", msg)
			}
		})
	}
}

// TestShorteningEventsPullsEvidenceDownWithIt is the case an administrator
// actually hits: "keep events for 45 days" while evidence sits at the 90-day
// default. Refusing would be an error about a field they never mentioned, and
// the number they were defending is not real anyway -- evidence lives on the
// event row, so the row's deletion takes it at 45 days whatever the setting
// says. Clamping stores the truth. The audit entry records that we did it.
func TestShorteningEventsPullsEvidenceDownWithIt(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 45, "reason": "test: shorten the window"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}

	body := decode(t, rec.Body)
	settings := retentionOf(t, body)
	if got := int(settings["evidence_days"].(float64)); got != 45 {
		t.Errorf("evidence_days is %d, want 45 -- clamped to the new event window", got)
	}
	if clamped, _ := body["clamped"].(bool); !clamped {
		t.Error("the response does not say a window was shortened for the caller")
	}

	detail := f.lastAuditDetail(t, "retention.configure")
	if c, _ := detail["evidence_clamped_to_event_window"].(bool); !c {
		t.Error("the audit entry does not record that we shortened a window ourselves")
	}

	// And it is not clamped when it does not need to be.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 400})
	if clamped, _ := decode(t, rec.Body)["clamped"].(bool); clamped {
		t.Error("a widening change reported clamping")
	}
}

func TestChangingRetentionIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	before := f.countAudit(t, "retention.configure")
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 45, "reason": "test: shorten the window"}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "retention.configure") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	// Both sides of the change. "Retention is 45 days" is a fact; "retention was
	// cut from 400 to 45 by this person on this date" is the sentence an
	// investigation with no events left needs to find.
	detail := f.lastAuditDetail(t, "retention.configure")
	from, ok := detail["event_days"].(map[string]any)
	if !ok {
		t.Fatalf("the audit entry does not record the change: %v", detail)
	}
	if int(from["from"].(float64)) != retention.Defaults.EventDays || int(from["to"].(float64)) != 45 {
		t.Errorf("audit recorded %v, want a move from %d to 45", from, retention.Defaults.EventDays)
	}

	if _, err := f.env.DB.VerifyAuditChain(ctx, f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestRetentionSettingsAreTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 45, "reason": "test: shorten the window"}); rec.Code != http.StatusOK {
		t.Fatalf("set for A: %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("read for B: %d", rec.Code)
	}
	settings := retentionOf(t, decode(t, rec.Body))
	if got := int(settings["event_days"].(float64)); got != retention.Defaults.EventDays {
		t.Errorf("tenant B sees %d event days, which is tenant A's setting", got)
	}
	if is, _ := settings["is_default"].(bool); !is {
		t.Error("tenant B was told it had chosen settings it never set")
	}
}

// updated_by is a raw id -- store.RetentionSettings.UpdatedByEmail resolves it
// the same way Device.RetiredByEmail and Incident's own
// AssignedEmail/ResolvedEmail already do. Checked through the actual HTTP
// envelope both handlers return, not just at the store layer, since a DTO
// could in principle strip the field before it reaches the console.
func TestUpdatedByEmailIsResolvedInBothRetentionResponses(t *testing.T) {
	f := newFixture(t)

	setRec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": 45, "reason": "test: shorten the window"})
	if setRec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", setRec.Code, setRec.Body)
	}
	setSettings := retentionOf(t, decode(t, setRec.Body))
	if got, _ := setSettings["updated_by_email"].(string); got != "admin@alpha.example" {
		t.Errorf("PUT response updated_by_email = %q, want admin@alpha.example", got)
	}

	getRec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a")
	if getRec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", getRec.Code, getRec.Body)
	}
	getSettings := retentionOf(t, decode(t, getRec.Body))
	if got, _ := getSettings["updated_by_email"].(string); got != "admin@alpha.example" {
		t.Errorf("GET response updated_by_email = %q, want admin@alpha.example", got)
	}
}

// Starter keeps 30 days and the sweeper deletes at that cap, but the shipped
// default window is 400. A Starter workspace was shown "400 days" on the Usage
// page and in Compliance beside a plan that keeps 30, which promised a year of
// history that the sweep would delete after a month.
func TestAStarterTenantIsToldWhatItsPlanActuallyKeeps(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// A plan with no cap says so with 0.
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/retention", "token-a").Body)
	if got := body["plan_cap_days"]; got != float64(0) {
		t.Fatalf("an uncapped plan reports plan_cap_days %v, want 0", got)
	}

	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "starter", nil); err != nil {
		t.Fatalf("set plan: %v", err)
	}
	body = decode(t, f.do(t, http.MethodGet, "/api/v1/retention", "token-a").Body)
	if got := body["plan_cap_days"]; got != float64(30) {
		t.Fatalf("a Starter tenant reports plan_cap_days %v, want 30", got)
	}

	// The usage page's "days kept" is what is kept, not what is configured.
	usage := f.usage(t, "token-a", "days=7")
	ret, _ := usage["retention"].(map[string]any)
	if got := ret["event_days"]; got != float64(30) {
		t.Errorf("Usage shows %v days of events kept on Starter, want the plan's 30", got)
	}
}

// The legal hold, as the console reads it: owner only to set and release,
// readable by every role, and the answer says when, by whom (an address, not
// a uuid) and why, under snake_case keys like the rest of the API.
func TestALegalHoldIsOwnerOnlyAndSaysWhoAndWhen(t *testing.T) {
	f := adaptiveFixture(t)
	hold := map[string]any{"reason": "regulator request, docket 2291"}

	for _, tok := range []string{"token-a", "token-a-auditor", "token-a-analyst"} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", tok, hold); rec.Code != http.StatusForbidden {
			t.Errorf("PUT as %s: %d, want 403: %s", tok, rec.Code, rec.Body)
		}
		if rec := f.do(t, http.MethodDelete, "/api/v1/retention/legal-hold", tok); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE as %s: %d, want 403: %s", tok, rec.Code, rec.Body)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/retention/legal-hold", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with no hold: %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["legal_hold"] != nil {
		t.Fatalf("no hold is set, yet GET answered %v", body["legal_hold"])
	}

	for _, blank := range []string{"", "   \t\n"} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", "token-a-owner", map[string]any{"reason": blank})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("PUT as the owner with reason %q: %d, want 400: %s", blank, rec.Code, rec.Body)
		}
	}
	if f.countAudit(t, "retention.legal_hold") != 0 {
		t.Error("a refused blank-reason hold was audited as placed")
	}
	if body := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/legal-hold", "token-a").Body); body["legal_hold"] != nil {
		t.Fatalf("a blank-reason PUT placed a hold: %v", body["legal_hold"])
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", "token-a-owner", hold)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT as the owner: %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "retention.legal_hold") != 1 {
		t.Error("placing the hold was not audited")
	}

	for _, tok := range []string{"token-a-owner", "token-a", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/retention/legal-hold", tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET as %s: %d %s", tok, rec.Code, rec.Body)
		}
		got, ok := decode(t, rec.Body)["legal_hold"].(map[string]any)
		if !ok {
			t.Fatalf("GET as %s: no legal_hold object: %s", tok, rec.Body)
		}
		if got["reason"] != "regulator request, docket 2291" {
			t.Errorf("GET as %s: reason = %v", tok, got["reason"])
		}
		if got["held_by_email"] != "owner@alpha.example" {
			t.Errorf("GET as %s: held_by_email = %v, want owner@alpha.example", tok, got["held_by_email"])
		}
		if s, _ := got["held_at"].(string); s == "" {
			t.Errorf("GET as %s: held_at missing: %v", tok, got)
		}
		if _, leaked := got["TenantID"]; leaked {
			t.Errorf("GET as %s: the tenant id is serialised: %v", tok, got)
		}
	}

	rec = f.do(t, http.MethodDelete, "/api/v1/retention/legal-hold", "token-a-owner")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE as the owner: %d %s", rec.Code, rec.Body)
	}
	if released, _ := decode(t, rec.Body)["released"].(bool); !released {
		t.Errorf("DELETE did not report the hold released: %s", rec.Body)
	}
	if f.countAudit(t, "retention.legal_hold_release") != 1 {
		t.Error("releasing the hold was not audited")
	}
	rec = f.do(t, http.MethodGet, "/api/v1/retention/legal-hold", "token-a")
	if body := decode(t, rec.Body); body["legal_hold"] != nil {
		t.Errorf("the hold is still served after release: %v", body["legal_hold"])
	}
}

// RET-1: before a window is shortened the console asks the server roughly how
// much the next sweep will delete at the new window, and shows it in the
// confirm. The preview stores nothing, counts only what the sweep would take,
// and says it cannot count the log lake.
func TestTheRetentionImpactPreviewCountsWhatTheNextSweepDeletes(t *testing.T) {
	f := newFixture(t)
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}
	for _, ago := range []time.Duration{100 * 24 * time.Hour, 120 * 24 * time.Hour, 5 * 24 * time.Hour} {
		if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: devices[0].ID,
			OccurredAt: time.Now().Add(-ago),
			Channel:    "usb", Operation: "file_copy", Verdict: "allow",
			DedupeKey: "ret1-" + uuid.NewString(), Severity: "low",
		}, func(int) (int, json.RawMessage) { return 0, nil }); err != nil {
			t.Fatalf("ingest event: %v", err)
		}
	}

	// Not for roles that cannot change retention.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/retention/impact", "token-a-analyst",
		map[string]any{"event_days": 60}); rec.Code != http.StatusForbidden {
		t.Errorf("an analyst got %d from the impact preview, want 403", rec.Code)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/retention/impact", "token-a",
		map[string]any{"event_days": 60, "lake_days": 30, "incident_days": 3000})
	if rec.Code != http.StatusOK {
		t.Fatalf("impact: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	byKey := map[string]map[string]any{}
	for _, raw := range body["classes"].([]any) {
		c := raw.(map[string]any)
		byKey[c["key"].(string)] = c
	}
	ev := byKey["events"]
	if ev["shortened"] != true || ev["from_days"] != float64(400) || ev["to_days"] != float64(60) {
		t.Errorf("events class is %v, want 400 → 60 shortened", ev)
	}
	if ev["rows"] != float64(2) {
		t.Errorf("events rows = %v, want the 2 events older than 60 days", ev["rows"])
	}
	// Evidence is clamped to the shorter event window, so it shortens too.
	if byKey["evidence"]["shortened"] != true || body["clamped"] != true {
		t.Errorf("evidence was not reported as clamped and shortened: %v, clamped %v", byKey["evidence"], body["clamped"])
	}
	if l := byKey["lake"]; l["shortened"] != true || l["rows"] != nil {
		t.Errorf("lake class is %v, want shortened with rows null (not countable)", l)
	}
	if i := byKey["incidents"]; i["shortened"] != false || i["rows"] != nil {
		t.Errorf("a lengthened incident window is %v, want not shortened and no count", i)
	}

	// Nothing was stored.
	settings := retentionOf(t, decode(t, f.do(t, http.MethodGet, "/api/v1/retention", "token-a").Body))
	if got := int(settings["event_days"].(float64)); got != 400 {
		t.Errorf("the preview changed event_days to %d", got)
	}

	// A value the server would refuse is refused here too, with the reason.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/retention/impact", "token-a",
		map[string]any{"event_days": 1}); rec.Code != http.StatusBadRequest {
		t.Errorf("an out-of-range preview got %d, want 400", rec.Code)
	}
}

// RET-1: the reason the console asks for before a shortening is on the audit
// row, with the windows that got shorter.
func TestAShorteningRecordsItsReasonInTheAuditRow(t *testing.T) {
	f := newFixture(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		// 380, not lower: the evidence window (365 by default) must stay inside
		// the event window, or it is clamped and shortened too.
		map[string]any{"event_days": 380, "reason": "  Board decision 12 Nov  "}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	detail := f.lastAuditDetail(t, "retention.configure")
	if detail["reason"] != "Board decision 12 Nov" {
		t.Errorf("audit reason = %v, want the trimmed reason", detail["reason"])
	}
	short, _ := detail["shortened"].([]any)
	if len(short) != 1 || short[0] != "events" {
		t.Errorf("audit shortened = %v, want [events]", detail["shortened"])
	}
}

// A shorter window deletes data for good at the next sweep, so the server
// refuses one without a reason, whoever the client is. Lengthening loses
// nothing and needs none.
func TestAShorteningWithoutAReasonIsRefused(t *testing.T) {
	f := newFixture(t)
	before := f.countAudit(t, "retention.configure")

	for _, body := range []map[string]any{
		{"event_days": 60},
		{"event_days": 60, "reason": "   "},
		// Only the evidence window, which shortens nothing else.
		{"evidence_days": 30},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%v = %d, want 400: %s", body, rec.Code, rec.Body)
		}
		if msg, _ := decode(t, rec.Body)["error"].(string); !containsFold(msg, "reason") {
			t.Errorf("%v: error %q does not say a reason is needed", body, msg)
		}
	}
	if got := f.countAudit(t, "retention.configure") - before; got != 0 {
		t.Errorf("a refused shortening wrote %d audit rows", got)
	}
	settings := retentionOf(t, decode(t, f.do(t, http.MethodGet, "/api/v1/retention", "token-a").Body))
	if got := int(settings["event_days"].(float64)); got != retention.Defaults.EventDays {
		t.Errorf("event_days = %d after a refused shortening, want the default %d", got, retention.Defaults.EventDays)
	}

	// Lengthening needs no reason.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": retention.Defaults.EventDays + 100}); rec.Code != http.StatusOK {
		t.Errorf("a lengthening without a reason = %d, want 200: %s", rec.Code, rec.Body)
	}
}
