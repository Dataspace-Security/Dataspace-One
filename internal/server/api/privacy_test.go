package api_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Employee privacy through the API: pseudonyms until a case is opened,
// coaching notes, and the employee false-positive count.

var pseudonymShape = regexp.MustCompile(`^User [0-9A-F]{6}$`)

func (f *fixture) incidentRow(t *testing.T, token string, id uuid.UUID) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/incidents", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list incidents = %d %s", rec.Code, rec.Body)
	}
	for _, raw := range decode(t, rec.Body)["incidents"].([]any) {
		row := raw.(map[string]any)
		if row["id"] == id.String() {
			return row
		}
	}
	t.Fatalf("incident %s not listed", id)
	return nil
}

func (f *fixture) eventRow(t *testing.T, token, query string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/events"+query, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list events = %d %s", rec.Code, rec.Body)
	}
	events := decode(t, rec.Body)["events"].([]any)
	if len(events) == 0 {
		t.Fatal("no events listed")
	}
	return events[0].(map[string]any)
}

// pseudonymsOn switches pseudonyms on with the default four-eyes reveal.
func (f *fixture) pseudonymsOn(t *testing.T) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner", map[string]any{"pseudonymise_users": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner PUT privacy = %d %s", rec.Code, rec.Body)
	}
}

// pseudonymsOnOnePerson switches pseudonyms on with four-eyes reveal off:
// the 0104 rule, where opening a case or holding people.identify shows a
// name. The tests of that rule use it.
func (f *fixture) pseudonymsOnOnePerson(t *testing.T) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner",
		map[string]any{"pseudonymise_users": true, "reveal_requires_approval": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner PUT privacy = %d %s", rec.Code, rec.Body)
	}
}

func TestPseudonymsAreOffByDefaultAndTheOwnersToSwitch(t *testing.T) {
	f := adaptiveFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/privacy", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET privacy = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["pseudonymise_users"] != false || body["coaching_enabled"] != true || body["pseudonyms_available"] != true {
		t.Errorf("defaults = %v", body)
	}
	if row := f.incidentRow(t, "token-a-analyst", incidentID); row["user_ref"] != "priya@alpha.example" || row["user_pseudonymous"] != nil {
		t.Errorf("pseudonyms off: row = %v", row)
	}

	// An administrator may switch coaching, not pseudonyms: turning them off
	// would show every analyst every name.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a", map[string]any{"pseudonymise_users": true}); rec.Code != http.StatusForbidden {
		t.Errorf("admin switching pseudonyms = %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-analyst", map[string]any{"coaching_enabled": false}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst switching coaching = %d, want 403", rec.Code)
	}
	f.pseudonymsOn(t)
	if got := f.auditActions(t, f.tenantA.ID, "privacy.update"); len(got) != 1 {
		t.Errorf("privacy.update audited %d times, want 1", len(got))
	}
}

func TestListsShowAStablePseudonymUntilACaseIsOpened(t *testing.T) {
	f := adaptiveFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.pseudonymsOnOnePerson(t)

	row := f.incidentRow(t, "token-a-analyst", incidentID)
	pseudonym, _ := row["user_ref"].(string)
	if !pseudonymShape.MatchString(pseudonym) || row["user_pseudonymous"] != true {
		t.Fatalf("incident row = %v, want a pseudonym", row)
	}
	if again := f.incidentRow(t, "token-a-auditor", incidentID)["user_ref"]; again != pseudonym {
		t.Errorf("the same user is %q to the analyst and %q to the auditor", pseudonym, again)
	}
	event := f.eventRow(t, "token-a-analyst", "?incident_id="+incidentID.String())
	if event["actor_user"] != pseudonym || event["user_pseudonymous"] != true {
		t.Errorf("event row = %v, want the incident's pseudonym", event)
	}
	// Second incident, same person: same pseudonym.
	second, _ := seedIncident(t, f, f.tenantA, nil)
	if got := f.incidentRow(t, "token-a-analyst", second)["user_ref"]; got != pseudonym {
		t.Errorf("the same person in a second incident is %q, want %q", got, pseudonym)
	}

	// A name typed into the filter would say who a pseudonym is.
	if rec := f.do(t, http.MethodGet, "/api/v1/events?actor=priya%40alpha.example", "token-a-analyst"); rec.Code != http.StatusBadRequest {
		t.Errorf("filtering by name with pseudonyms on = %d, want 400", rec.Code)
	}
	// And so would a search that found the case by its user's name.
	rec := f.do(t, http.MethodGet, "/api/v1/search?q=priya", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("search = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), incidentID.String()) || strings.Contains(rec.Body.String(), "priya@") {
		t.Errorf("a search by name found the pseudonymous case: %s", rec.Body)
	}

	// The owner holds people.identify and sees the recorded user.
	if got := f.incidentRow(t, "token-a-owner", incidentID); got["user_ref"] != "priya@alpha.example" || got["user_pseudonymous"] != nil {
		t.Errorf("owner row = %v, want the recorded user", got)
	}
	// Nothing about the person in the response the analyst got.
	if strings.Contains(f.do(t, http.MethodGet, "/api/v1/incidents", "token-a-analyst").Body.String(), "priya") {
		t.Error("the analyst's incident list names the user")
	}
}

func TestOpeningACaseRevealsItsUserAndIsAuditedOnce(t *testing.T) {
	f := adaptiveFixture(t)
	assigned, _ := seedIncident(t, f, f.tenantA, nil)
	opened, _ := seedIncident(t, f, f.tenantA, nil)
	untouched, _ := seedIncident(t, f, f.tenantA, nil)
	f.pseudonymsOnOnePerson(t)

	analyst, err := f.env.DB.UserByEmail(t.Context(), f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	// Assigning a case opens it.
	if rec := f.postJSON(t, "/api/v1/incidents/"+assigned.String()+"/assign", "token-a", map[string]any{"assigned_to": analyst.ID}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	row := f.incidentRow(t, "token-a-analyst", assigned)
	if row["user_ref"] != "priya@alpha.example" || row["identity_revealed"] != true {
		t.Errorf("assigned case = %v, want the recorded user", row)
	}
	// Its events now name the user too.
	if ev := f.eventRow(t, "token-a-analyst", "?incident_id="+assigned.String()); ev["actor_user"] != "priya@alpha.example" {
		t.Errorf("an opened case's event = %v", ev)
	}
	// Opening it explicitly is the other way.
	rec := f.postJSON(t, "/api/v1/incidents/"+opened.String()+"/reveal", "token-a-analyst", nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["user_ref"] != "priya@alpha.example" {
		t.Fatalf("reveal = %d %s", rec.Code, rec.Body)
	}
	// A second open of the same case is not a second reveal.
	f.postJSON(t, "/api/v1/incidents/"+opened.String()+"/reveal", "token-a", nil)
	f.postJSON(t, "/api/v1/incidents/"+assigned.String()+"/status", "token-a", map[string]any{"status": "investigating"})

	reveals := f.auditActions(t, f.tenantA.ID, "incident.identity_reveal")
	if len(reveals) != 2 {
		t.Errorf("identity reveals audited %d times, want 2 (one per case)", len(reveals))
	}
	// An auditor cannot open a case, and a case nobody opened stays hidden.
	if rec := f.postJSON(t, "/api/v1/incidents/"+untouched.String()+"/reveal", "token-a-auditor", nil); rec.Code != http.StatusForbidden {
		t.Errorf("auditor reveal = %d, want 403", rec.Code)
	}
	if got := f.incidentRow(t, "token-a-analyst", untouched)["user_ref"].(string); !pseudonymShape.MatchString(got) {
		t.Errorf("an unopened case shows %q", got)
	}
	// Tenant B cannot open tenant A's case.
	if rec := f.postJSON(t, "/api/v1/incidents/"+untouched.String()+"/reveal", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant reveal = %d, want 404", rec.Code)
	}
}

func TestEvidenceIsAlwaysMaskedWhenShown(t *testing.T) {
	f := newFixture(t)
	// An older or altered agent sent the identifier itself.
	_, eventID := seedIncident(t, f, f.tenantA,
		[]byte(`[{"detector":"aadhaar","redacted":"234567890124","count":1,"raw":"234567890124"},`+
			`{"detector":"pan","redacted":"XXXXXX234F","count":2}]`))
	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence")
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence = %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if strings.Contains(body, "234567890124") || strings.Contains(body, "raw") {
		t.Fatalf("unmasked evidence was shown: %s", body)
	}
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if items[0]["redacted"] != "XXXXXXXX0124" || items[1]["redacted"] != "XXXXXX234F" {
		t.Errorf("items = %v", items)
	}

	_, garbage := seedIncident(t, f, f.tenantA, []byte(`"234567890124"`))
	if rec := f.do(t, http.MethodGet, "/api/v1/events/"+garbage.String()+"/evidence", "token-a-evidence"); rec.Code != http.StatusNotFound {
		t.Errorf("evidence that is not the masked array = %d, want 404", rec.Code)
	}
}

// Hash-only evidence (PRD 38) is shown as it came: detector, count, content
// hash. A hash that is not one is dropped rather than shown, and the
// evidence level is accepted on a policy end to end.
func TestHashOnlyEvidenceIsShownWithoutAnyValue(t *testing.T) {
	f := newFixture(t)
	sum := strings.Repeat("ab", 32)
	_, eventID := seedIncident(t, f, f.tenantA,
		[]byte(`[{"detector":"aadhaar","count":3,"content_sha256":"`+sum+`"},`+
			`{"detector":"pan","count":1,"content_sha256":"not a hash 234567890124"}]`))
	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence")
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence = %d %s", rec.Code, rec.Body)
	}
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if items[0]["content_sha256"] != sum || items[0]["redacted"] != nil || items[0]["count"] != float64(3) {
		t.Errorf("hash item = %v", items[0])
	}
	if _, ok := items[1]["content_sha256"]; ok || strings.Contains(rec.Body.String(), "234567890124") {
		t.Errorf("a malformed hash was shown: %s", rec.Body)
	}

	body := policyWith(map[string]any{"channel": []string{"usb"}})
	body["document"].(map[string]any)["action"] = map[string]any{"verdict": "block", "capture_evidence": "hash"}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", body); rec.Code != http.StatusCreated {
		t.Errorf("a policy with hash evidence = %d %s", rec.Code, rec.Body)
	}
}

func TestCoachingNotesOverridesAndTheSwitchReachTheBundle(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/coaching", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET coaching = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	notes := body["notes"].([]any)
	if body["enabled"] != true || len(notes) != len(coaching.Catalogue()) {
		t.Fatalf("coaching = %v", body)
	}
	first := notes[0].(map[string]any)
	if first["hi"].(map[string]any)["text"] == "" || first["override"] != nil {
		t.Errorf("first note = %v", first)
	}

	put := func(token, topic string, body any) int {
		return f.sendJSON(t, http.MethodPut, "/api/v1/coaching/"+topic, token, body).Code
	}
	hindi := "आधार नंबर केवल CRM में रखें।"
	if code := put("token-a-analyst", coaching.TopicIdentity, map[string]any{"text_hi": hindi}); code != http.StatusForbidden {
		t.Errorf("analyst override = %d, want 403", code)
	}
	if code := put("token-a", "no-such-topic", map[string]any{"text_hi": hindi}); code != http.StatusNotFound {
		t.Errorf("unknown topic = %d, want 404", code)
	}
	if code := put("token-a", coaching.TopicIdentity, map[string]any{"text_en": strings.Repeat("x", coaching.MaxTextChars+1)}); code != http.StatusBadRequest {
		t.Errorf("over-long override = %d, want 400", code)
	}
	if code := put("token-a", coaching.TopicIdentity, map[string]any{"text_hi": "  " + hindi + "  "}); code != http.StatusOK {
		t.Fatalf("admin override = %d", code)
	}
	if got := f.auditActions(t, f.tenantA.ID, "coaching.override"); len(got) != 1 {
		t.Errorf("coaching.override audited %d times", len(got))
	}
	// Tenant B sees the shipped text, not tenant A's.
	for _, raw := range decode(t, f.do(t, http.MethodGet, "/api/v1/coaching", "token-b").Body)["notes"].([]any) {
		if raw.(map[string]any)["override"] != nil {
			t.Errorf("tenant B sees an override: %v", raw)
		}
	}

	// Published: the bundle carries the override, the tenant's Hindi
	// winning and its English left to the default.
	served := f.publishAndRead(t)
	if served.Coaching == nil || served.Coaching.Off ||
		served.Coaching.Overrides[coaching.TopicIdentity].HI != hindi ||
		served.Coaching.Overrides[coaching.TopicIdentity].EN != "" {
		t.Fatalf("served coaching = %+v", served.Coaching)
	}
	notesOut := coaching.Resolve([]string{coaching.TopicIdentity}, served.Coaching.Off, served.Coaching.Overrides)
	if notesOut[0].HI.Body != hindi || notesOut[0].EN.Body == "" {
		t.Errorf("resolved = %+v", notesOut)
	}

	// Switched off: the bundle says so.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a", map[string]any{"coaching_enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("switch off = %d %s", rec.Code, rec.Body)
	}
	if served := f.publishAndRead(t); served.Coaching == nil || !served.Coaching.Off {
		t.Errorf("served coaching after switching off = %+v", served.Coaching)
	}

	// Both languages cleared removes the override.
	if code := put("token-a", coaching.TopicIdentity, map[string]any{}); code != http.StatusOK {
		t.Fatalf("clear = %d", code)
	}
	overrides, err := f.env.DB.CoachingOverrides(t.Context(), f.tenantA.ID)
	if err != nil || len(overrides) != 0 {
		t.Errorf("overrides after clearing = %v, %v", overrides, err)
	}
}

func (f *fixture) publishAndRead(t *testing.T) policy.Bundle {
	t.Helper()
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"allow_empty": true}); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	latest, err := f.env.DB.LatestBundle(t.Context(), f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var b policy.Bundle
	if err := json.Unmarshal(latest.Payload, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEmployeeFalsePositiveReportsShowOnTheEventAndCountTowardsTuning(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	events, err := f.env.DB.ListEvents(t.Context(), f.tenantA.ID, store.EventFilter{IncidentID: &incidentID})
	if err != nil || len(events) != 1 {
		t.Fatalf("events = %v, %v", events, err)
	}
	ev := events[0]
	policyID := f.policyWith(t, "Customer data to USB", "block")
	pid := uuid.MustParse(policyID)
	if _, err := f.env.DB.CreateFalsePositiveReport(t.Context(), f.tenantA.ID, ev.DeviceID, ev.EventID,
		&pid, "Dummy numbers from the training deck", time.Now()); err != nil {
		t.Fatal(err)
	}

	row := f.eventRow(t, "token-a-auditor", "?incident_id="+incidentID.String())
	report, ok := row["employee_fp_report"].(map[string]any)
	if !ok || report["comment"] != "Dummy numbers from the training deck" {
		t.Errorf("event row = %v, want the employee's report", row)
	}
	if got := f.incidentRow(t, "token-a-analyst", incidentID)["employee_fp_reports"]; got != float64(1) {
		t.Errorf("employee_fp_reports = %v, want 1", got)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/false-positive-reports/summary?days=7", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body)
	}
	policies := decode(t, rec.Body)["policies"].([]any)
	if len(policies) != 1 {
		t.Fatalf("summary = %v", policies)
	}
	p := policies[0].(map[string]any)
	if p["policy_id"] != policyID || p["policy_name"] != "Customer data to USB" || p["employee_fp_reports"] != float64(1) {
		t.Errorf("summary row = %v", p)
	}
	// Tenant B counts nothing of tenant A's.
	if got := decode(t, f.do(t, http.MethodGet, "/api/v1/false-positive-reports/summary", "token-b").Body)["policies"].([]any); len(got) != 0 {
		t.Errorf("tenant B's summary = %v", got)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/false-positive-reports/summary?days=0", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("days=0 = %d, want 400", rec.Code)
	}
}
