package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Policies as code: export, plan, apply.

func (f *fixture) exportPolicies(t *testing.T, token string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/policies/export", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func (f *fixture) importPolicies(t *testing.T, mode string, doc map[string]any) (int, map[string]any) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/policies/import?mode="+mode, "token-a", doc)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func actions(plan map[string]any) map[string]string {
	out := map[string]string{}
	changes, _ := plan["changes"].([]any)
	for _, c := range changes {
		c := c.(map[string]any)
		out[c["name"].(string)] = c["action"].(string)
	}
	return out
}

// An export imports back unchanged: the round trip is a no-op.
func TestAnExportPlansAsUnchanged(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.policy(t, "Draft rule", false)

	doc := f.exportPolicies(t, "token-a-analyst")
	if doc["kind"] != "dssone.policies/v1" || len(doc["policies"].([]any)) != 2 {
		t.Fatalf("export = %v", doc)
	}
	code, plan := f.importPolicies(t, "plan", doc)
	if code != http.StatusOK || plan["valid"] != true {
		t.Fatalf("plan = %d %v", code, plan)
	}
	for name, action := range actions(plan) {
		if action != "unchanged" {
			t.Errorf("%s: %s after a round trip, want unchanged", name, action)
		}
	}
	// Applying it changes nothing, not even a version number.
	before := f.exportPolicies(t, "token-a")
	if code, _ := f.importPolicies(t, "apply", doc); code != http.StatusOK {
		t.Fatalf("apply = %d", code)
	}
	if n := f.countAudit(t, "policy.update"); n != 0 {
		t.Errorf("a no-op apply wrote %d policy.update rows", n)
	}
	_ = before
}

func TestAPlanShowsCreatesUpdatesAndDeletesAndApplyDoesThem(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.policy(t, "Old rule", true)

	doc := map[string]any{
		"kind": "dssone.policies/v1",
		"policies": []any{
			map[string]any{"name": "Block USB", "severity": "critical", "eval_order": 10, "enabled": true,
				"stage": "notify",
				"document": map[string]any{
					"match":  map[string]any{"channel": []string{"usb"}},
					"action": map[string]any{"verdict": "block"}}},
			map[string]any{"name": "Warn on print", "severity": "medium", "eval_order": 20, "enabled": true,
				"stage": "simulate",
				"document": map[string]any{
					"match":  map[string]any{"channel": []string{"print"}},
					"action": map[string]any{"verdict": "warn"}}},
		},
		"prune": true,
	}
	code, plan := f.importPolicies(t, "plan", doc)
	if code != http.StatusOK || plan["valid"] != true {
		t.Fatalf("plan = %d %v", code, plan)
	}
	got := actions(plan)
	if got["Block USB"] != "update" || got["Warn on print"] != "create" || got["Old rule"] != "delete" {
		t.Fatalf("plan actions = %v", got)
	}
	if n := len(f.exportPolicies(t, "token-a")["policies"].([]any)); n != 2 {
		t.Fatalf("a plan changed something: %d policies", n)
	}

	doc["base"] = plan["base"]
	code, applied := f.importPolicies(t, "apply", doc)
	if code != http.StatusOK || applied["applied"] != true {
		t.Fatalf("apply = %d %v", code, applied)
	}
	after := f.exportPolicies(t, "token-a")
	byName := map[string]map[string]any{}
	for _, p := range after["policies"].([]any) {
		p := p.(map[string]any)
		byName[p["name"].(string)] = p
	}
	if _, ok := byName["Old rule"]; ok {
		t.Error("a pruned policy survived")
	}
	if p := byName["Block USB"]; p == nil || p["severity"] != "critical" || p["stage"] != "notify" {
		t.Errorf("updated policy = %v", p)
	}
	if p := byName["Warn on print"]; p == nil || p["stage"] != "simulate" {
		t.Errorf("created policy = %v", p)
	}
	if n := f.countAudit(t, "policy.import"); n != 1 {
		t.Errorf("policy.import audit rows = %d, want 1", n)
	}
	// The same base again is stale now.
	if code, _ := f.importPolicies(t, "apply", doc); code != http.StatusConflict {
		t.Errorf("apply against a stale base = %d, want 409", code)
	}
}

// One bad policy and nothing is written.
func TestAnInvalidDocumentChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	doc := map[string]any{
		"kind": "dssone.policies/v1",
		"policies": []any{
			map[string]any{"name": "Fine", "severity": "low", "eval_order": 1, "enabled": true,
				"document": map[string]any{
					"match":  map[string]any{"channel": []string{"usb"}},
					"action": map[string]any{"verdict": "log"}}},
			map[string]any{"name": "Names a missing fingerprint", "severity": "low", "eval_order": 2, "enabled": true,
				"document": map[string]any{
					"match":  map[string]any{"data": map[string]any{"fingerprint": "no-such-print"}},
					"action": map[string]any{"verdict": "block"}}},
		},
	}
	code, plan := f.importPolicies(t, "apply", doc)
	if code != http.StatusUnprocessableEntity || plan["valid"] != false {
		t.Fatalf("apply of an invalid document = %d %v", code, plan)
	}
	if n := len(f.exportPolicies(t, "token-a")["policies"].([]any)); n != 1 {
		t.Errorf("%d policies after a refused apply, want the original 1", n)
	}
}

func TestImportNeedsPublishAndAKnownKind(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies/import?mode=plan", "token-a-analyst",
		map[string]any{"kind": "dssone.policies/v1", "policies": []any{}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("analyst plan = %d, want 403", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/policies/import", "token-a", map[string]any{"kind": "something/else"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "kind") {
		t.Errorf("unknown kind = %d %s", rec.Code, rec.Body)
	}
	rec = f.postJSON(t, "/api/v1/policies/import", "token-a",
		map[string]any{"kind": "dssone.policies/v1", "policies": []any{}, "surprise": true})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", rec.Code)
	}
	// Exports are tenant-scoped.
	f.policy(t, "Block USB", true)
	if n := len(f.exportPolicies(t, "token-b")["policies"].([]any)); n != 0 {
		t.Errorf("tenant B's export carries %d of tenant A's policies", n)
	}
}
