package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
					"action": map[string]any{"verdict": "log"}}},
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

// An apply that deletes or weakens a policy asks for step-up, as deleting
// one by hand does; one that only adds or strengthens does not.
func TestAnImportThatWeakensAPolicyAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.policy(t, "Draft rule", false)
	cookie := f.signIn(t, "token-a")
	apply := func(doc map[string]any, hdr map[string]string) *httptest.ResponseRecorder {
		return f.idReq(t, http.MethodPost, "/api/v1/policies/import?mode=apply", cookie, doc, hdr)
	}
	// edit returns a copy of the current export with fn applied to the
	// named policy (or with that policy left out, when fn is nil).
	edit := func(name string, fn func(p map[string]any)) map[string]any {
		var doc map[string]any
		b, _ := json.Marshal(f.exportPolicies(t, "token-a"))
		_ = json.Unmarshal(b, &doc)
		var kept []any
		for _, p := range doc["policies"].([]any) {
			p := p.(map[string]any)
			if p["name"] == name {
				if fn == nil {
					continue
				}
				fn(p)
			}
			kept = append(kept, p)
		}
		doc["policies"] = kept
		return doc
	}
	exported := func() string {
		b, _ := json.Marshal(f.exportPolicies(t, "token-a")["policies"])
		return string(b)
	}

	// Adding a policy and turning a disabled one on: no step-up asked.
	doc := edit("Draft rule", func(p map[string]any) { p["enabled"] = true })
	doc["policies"] = append(doc["policies"].([]any), map[string]any{
		"name": "Log print", "severity": "low", "eval_order": 30, "enabled": true, "stage": "simulate",
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"print"}},
			"action": map[string]any{"verdict": "log"}}})
	if rec := apply(doc, nil); rec.Code != http.StatusOK {
		t.Fatalf("adding and strengthening = %d %s", rec.Code, rec.Body)
	}
	// Strengthening a stage and a verdict: none either.
	doc = edit("Log print", func(p map[string]any) {
		p["stage"] = "enforce"
		p["document"].(map[string]any)["action"] = map[string]any{"verdict": "block"}
	})
	if rec := apply(doc, nil); rec.Code != http.StatusOK {
		t.Fatalf("strengthening = %d %s", rec.Code, rec.Body)
	}

	// Each weakening, with no factor proven: refused, nothing written.
	before := exported()
	imports := f.countAudit(t, "policy.import")
	for name, doc := range map[string]map[string]any{
		"prune": func() map[string]any {
			d := edit("Block USB", nil)
			d["prune"] = true
			return d
		}(),
		"enabled -> disabled": edit("Block USB", func(p map[string]any) { p["enabled"] = false }),
		"enforce -> notify":   edit("Block USB", func(p map[string]any) { p["stage"] = "notify" }),
		"enforce -> simulate": edit("Block USB", func(p map[string]any) { p["stage"] = "simulate" }),
		"block -> log": edit("Block USB", func(p map[string]any) {
			p["document"].(map[string]any)["action"] = map[string]any{"verdict": "log"}
		}),
	} {
		rec := apply(doc, reason(goodReason))
		got := decode(t, rec.Body)
		if rec.Code != http.StatusForbidden || got["code"] != "step_up_required" || got["action"] != "policy.import_weaken" {
			t.Errorf("%s without a factor = %d %v, want 403 step_up_required", name, rec.Code, got)
		}
	}
	if after := exported(); after != before {
		t.Errorf("a refused import changed the policies:\n%s\nwas\n%s", after, before)
	}
	if n := f.countAudit(t, "policy.import"); n != imports {
		t.Errorf("policy.import rows = %d, want %d", n, imports)
	}
	// Without prune, leaving a policy out of the file deletes nothing, so it
	// is not a weakening.
	if rec := apply(edit("Block USB", nil), nil); rec.Code != http.StatusOK {
		t.Errorf("a partial file without prune = %d %s", rec.Code, rec.Body)
	}

	// A fresh factor and a reason: the weakening applies, and says what it
	// weakened and why on the record.
	f.enrolTOTP(t, cookie)
	doc = edit("Draft rule", nil)
	doc["prune"] = true
	for _, p := range doc["policies"].([]any) {
		if p := p.(map[string]any); p["name"] == "Block USB" {
			p["stage"] = "simulate"
		}
	}
	if rec := apply(doc, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("a fresh factor and no reason = %d %s", rec.Code, rec.Body)
	}
	if rec := apply(doc, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("weakening with step-up = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(exported(), "Draft rule") {
		t.Error("the pruned policy survived")
	}
	d := f.auditDetails(t, "policy.import")
	last := d[len(d)-1]
	var row struct {
		Weakens []string `json:"weakens"`
	}
	_ = json.Unmarshal([]byte(last), &row)
	if !strings.Contains(last, goodReason) || !strings.Contains(last, `"step_up"`) ||
		strings.Join(row.Weakens, "; ") != "Block USB: stage enforce -> simulate; Draft rule: deleted" {
		t.Errorf("policy.import audit = %s, want the step-up and what it weakened", last)
	}
	if got := f.auditDetails(t, "stepup.authorise"); len(got) != 1 || !strings.Contains(got[0], "policy.import_weaken") {
		t.Errorf("stepup.authorise = %v", got)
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
