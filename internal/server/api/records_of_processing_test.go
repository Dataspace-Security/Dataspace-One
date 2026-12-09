package api_test

import (
	"encoding/csv"
	"net/http"
	"strings"
	"testing"
)

// PRD 38 (DPDP): the record of processing is generated from what the
// workspace has configured, so it changes when the settings do.

func TestTheRecordOfProcessingFollowsTheSettings(t *testing.T) {
	f := adaptiveFixture(t)
	path := "/api/v1/privacy/records-of-processing"

	body := policyWith(map[string]any{"all": []any{
		map[string]any{"channel": []string{"usb", "email"}},
		map[string]any{"data": map[string]any{"detector": "aadhaar"}},
	}})
	body["name"] = "Aadhaar to USB or email"
	body["document"].(map[string]any)["action"] = map[string]any{"verdict": "block", "capture_evidence": "hash"}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", body); rec.Code != http.StatusCreated {
		t.Fatalf("create policy = %d %s", rec.Code, rec.Body)
	}
	f.pseudonymsOn(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy/monitoring-exclusions", "token-a",
		map[string]any{"hosts": []string{"*.bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("exclusions = %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, path, "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	mon := got["monitoring"].(map[string]any)
	channels := mon["channels"].([]any)
	if len(channels) != 2 || channels[0] != "email" || channels[1] != "usb" || mon["every_channel"] != false {
		t.Errorf("monitoring = %v, want email and usb", mon)
	}
	if modes := got["evidence"].(map[string]any)["modes"].(map[string]any); modes["hash"] != float64(1) {
		t.Errorf("evidence modes = %v", modes)
	}
	id := got["identity"].(map[string]any)
	if id["pseudonymised"] != true || id["reveal_needs_two_people"] != true || id["reveal_window_hours"] != float64(24) {
		t.Errorf("identity = %v", id)
	}
	who := id["who_can_reveal"].([]any)
	if !containsAny(who, "analyst@alpha.example") || containsAny(who, "auditor@alpha.example") {
		t.Errorf("who can reveal = %v; want triage roles, not the auditor", who)
	}
	if direct := id["see_names_directly"].([]any); len(direct) != 0 {
		t.Errorf("under four-eyes nobody sees names directly, got %v", direct)
	}
	if hosts := got["exclusions"].(map[string]any)["hosts"].([]any); len(hosts) != 1 || hosts[0] != "*.bank.example" {
		t.Errorf("exclusions = %v", got["exclusions"])
	}
	if ret := got["retention"].(map[string]any); ret["event_days"] == float64(0) {
		t.Errorf("retention = %v", ret)
	}

	// Four-eyes off: the owner's people.identify is listed as seeing names.
	f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner", map[string]any{"reveal_requires_approval": false})
	id = decode(t, f.do(t, http.MethodGet, path, "token-a").Body)["identity"].(map[string]any)
	if id["reveal_needs_two_people"] != false || !containsAny(id["see_names_directly"].([]any), "owner@alpha.example") {
		t.Errorf("identity with four-eyes off = %v", id)
	}

	// The CSV export is the same record, and is audited.
	csvRec := f.do(t, http.MethodGet, path+"?format=csv", "token-a")
	if csvRec.Code != http.StatusOK || !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV = %d %s", csvRec.Code, csvRec.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(csvRec.Body.String())).ReadAll()
	if err != nil || len(rows) < 10 || rows[0][0] != "Section" {
		t.Fatalf("CSV rows = %v, %v", rows, err)
	}
	if !strings.Contains(csvRec.Body.String(), "*.bank.example") {
		t.Error("the CSV does not list the excluded site")
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "privacy.records_of_processing.export")); n != 1 {
		t.Errorf("CSV export audited %d times, want 1", n)
	}
	if rec := f.do(t, http.MethodGet, path+"?format=pdf", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("format=pdf = %d, want 400", rec.Code)
	}
}

func containsAny(list []any, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
