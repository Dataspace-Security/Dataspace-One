package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Narrowing what a live policy matches switches it off as surely as
// deleting it, so it asks for the same step-up -- on PUT /policies/{id} and
// on a policies-as-code apply alike (policy_weaken.go).

// uploadMatch is a live-policy match with a channel list, a detector and a
// destination list to take things out of.
func uploadMatch(channels []string, detector string, domains []string) map[string]any {
	all := []any{map[string]any{"channel": channels}}
	if detector != "" {
		all = append(all, map[string]any{"data": map[string]any{"detector": detector}})
	}
	if domains != nil {
		all = append(all, map[string]any{"destination": map[string]any{"domains": domains}})
	}
	return map[string]any{"all": all}
}

func (f *fixture) uploadPolicy(t *testing.T, name string, enabled bool) string {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": name, "severity": "high", "eval_order": 10, "enabled": enabled,
		"document": map[string]any{
			"match":  uploadMatch([]string{"browser_upload", "email"}, "aadhaar", []string{"*.dropbox.com", "*.box.com"}),
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s = %d %s", name, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)["ID"].(string)
}

func TestNarrowingALivePolicysMatchAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	names := map[string]string{}
	newPolicy := func(name string, enabled bool) string {
		id := f.uploadPolicy(t, name, enabled)
		names[id] = name
		return id
	}
	id := newPolicy("Aadhaar to cloud storage", true)
	cookie := f.signIn(t, "token-a")
	put := func(policyID string, match map[string]any, enabled bool, hdr map[string]string) int {
		rec := f.idReq(t, http.MethodPut, "/api/v1/policies/"+policyID, cookie, map[string]any{
			"name": names[policyID], "severity": "high", "eval_order": 10, "enabled": enabled,
			"document": map[string]any{"match": match, "action": map[string]any{"verdict": "block"}},
		}, hdr)
		if rec.Code == http.StatusForbidden {
			if got := decode(t, rec.Body); got["code"] != "step_up_required" || got["action"] != "policy.update_weaken" {
				t.Errorf("refusal = %v", got)
			}
		}
		return rec.Code
	}
	version := func(policyID string) float64 {
		_, v := f.policyState(t, policyID)
		return v
	}
	channels := []string{"browser_upload", "email"}
	domains := []string{"*.dropbox.com", "*.box.com"}

	// Unchanged and widened: no step-up.
	if code := put(id, uploadMatch(channels, "aadhaar", domains), true, nil); code != http.StatusOK {
		t.Fatalf("unchanged = %d", code)
	}
	if code := put(id, uploadMatch(append(channels, "ai_prompt"), "aadhaar",
		append(domains, "*.wetransfer.com")), true, nil); code != http.StatusOK {
		t.Fatalf("widened = %d", code)
	}

	// Narrowed, with no factor: refused, and no new version.
	before := version(id)
	for name, match := range map[string]map[string]any{
		"a channel removed":  uploadMatch([]string{"browser_upload"}, "aadhaar", append(domains, "*.wetransfer.com")),
		"the detector gone":  uploadMatch(append(channels, "ai_prompt"), "", append(domains, "*.wetransfer.com")),
		"a detector swapped": uploadMatch(append(channels, "ai_prompt"), "pan", append(domains, "*.wetransfer.com")),
		"a domain removed":   uploadMatch(append(channels, "ai_prompt"), "aadhaar", domains[:1]),
	} {
		if code := put(id, match, true, reason(goodReason)); code != http.StatusForbidden {
			t.Errorf("%s without a factor = %d, want 403", name, code)
		}
	}
	if after := version(id); after != before {
		t.Errorf("a refused narrowing published version %v (was %v)", after, before)
	}

	// A policy that is off is not asked: disabled, or simulating.
	off := newPolicy("Draft upload rule", false)
	if code := put(off, uploadMatch([]string{"browser_upload"}, "", nil), false, nil); code != http.StatusOK {
		t.Errorf("narrowing a disabled policy = %d", code)
	}
	sim := newPolicy("Simulated upload rule", true)
	if rec := f.postJSON(t, "/api/v1/policies/"+sim+"/stage", "token-a",
		map[string]any{"stage": "simulate"}); rec.Code != http.StatusOK {
		t.Fatalf("stage simulate = %d %s", rec.Code, rec.Body)
	}
	if code := put(sim, uploadMatch([]string{"browser_upload"}, "", nil), true, nil); code != http.StatusOK {
		t.Errorf("narrowing a simulating policy = %d", code)
	}

	// With a fresh factor and a reason it goes through, and says so.
	f.enrolTOTP(t, cookie)
	if code := put(id, uploadMatch([]string{"browser_upload"}, "aadhaar", domains), true, reason(goodReason)); code != http.StatusOK {
		t.Fatalf("narrowing with step-up = %d", code)
	}
	d := f.auditDetails(t, "policy.update")
	var row struct {
		Weakens []string `json:"weakens"`
		StepUp  any      `json:"step_up"`
	}
	_ = json.Unmarshal([]byte(d[len(d)-1]), &row)
	got := strings.Join(row.Weakens, "; ")
	if row.StepUp == nil || !strings.Contains(got, "channel email removed") ||
		!strings.Contains(got, "channel ai_prompt removed") || !strings.Contains(got, "*.wetransfer.com removed") {
		t.Errorf("policy.update audit = %s", d[len(d)-1])
	}
}

func TestAnImportThatNarrowsALivePolicysMatchAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	f.uploadPolicy(t, "Aadhaar to cloud storage", true)
	cookie := f.signIn(t, "token-a")
	withMatch := func(match map[string]any) map[string]any {
		doc := f.exportPolicies(t, "token-a")
		p := doc["policies"].([]any)[0].(map[string]any)
		p["document"].(map[string]any)["match"] = match
		return doc
	}
	apply := func(doc map[string]any, hdr map[string]string) int {
		rec := f.idReq(t, http.MethodPost, "/api/v1/policies/import?mode=apply", cookie, doc, hdr)
		if rec.Code == http.StatusForbidden {
			if got := decode(t, rec.Body); got["action"] != "policy.import_weaken" {
				t.Errorf("refusal = %v", got)
			}
		}
		return rec.Code
	}
	exported := func() string {
		b, _ := json.Marshal(f.exportPolicies(t, "token-a")["policies"])
		return string(b)
	}
	channels := []string{"browser_upload", "email"}
	domains := []string{"*.dropbox.com", "*.box.com"}

	if code := apply(withMatch(uploadMatch(append(channels, "ai_prompt"), "aadhaar", domains)), nil); code != http.StatusOK {
		t.Fatalf("a widened match = %d", code)
	}
	before := exported()
	for name, match := range map[string]map[string]any{
		"a channel removed": uploadMatch(channels, "aadhaar", domains),
		"the detector gone": uploadMatch(append(channels, "ai_prompt"), "", domains),
		"a domain removed":  uploadMatch(append(channels, "ai_prompt"), "aadhaar", domains[1:]),
	} {
		if code := apply(withMatch(match), reason(goodReason)); code != http.StatusForbidden {
			t.Errorf("%s without a factor = %d, want 403", name, code)
		}
	}
	if after := exported(); after != before {
		t.Errorf("a refused import changed the policies:\n%s\nwas\n%s", after, before)
	}

	f.enrolTOTP(t, cookie)
	if code := apply(withMatch(uploadMatch(channels, "aadhaar", domains)), reason(goodReason)); code != http.StatusOK {
		t.Fatalf("narrowing with step-up = %d", code)
	}
	d := f.auditDetails(t, "policy.import")
	if last := d[len(d)-1]; !strings.Contains(last, "Aadhaar to cloud storage: channel ai_prompt removed") ||
		!strings.Contains(last, `"step_up"`) {
		t.Errorf("policy.import audit = %s", last)
	}
}

// exportedRow is one policy as the export shows it: enabled, stage, verdict.
func (f *fixture) exportedRow(t *testing.T, name string) (enabled bool, stage, verdict string) {
	t.Helper()
	for _, p := range f.exportPolicies(t, "token-a")["policies"].([]any) {
		p := p.(map[string]any)
		if p["name"] == name {
			action := p["document"].(map[string]any)["action"].(map[string]any)
			stage, _ = p["stage"].(string)
			if stage == "" {
				stage = "enforce"
			}
			return p["enabled"].(bool), stage, action["verdict"].(string)
		}
	}
	t.Fatalf("no policy %q in the export", name)
	return
}

// stepUpRefusal checks a 403 is the step-up ask for action.
func stepUpRefusal(t *testing.T, name string, code int, body map[string]any, action string) {
	t.Helper()
	if code != http.StatusForbidden || body["code"] != "step_up_required" || body["action"] != action {
		t.Errorf("%s without a factor = %d %v, want 403 step_up_required for %s", name, code, body, action)
	}
}

// The row's on/off switch: switching off a policy that is on asks.
func TestSwitchingOffALivePolicyAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	on := f.uploadPolicy(t, "Live rule", true)
	off := f.uploadPolicy(t, "Draft rule", false)
	sim := f.uploadPolicy(t, "Simulated rule", true)
	if rec := f.postJSON(t, "/api/v1/policies/"+sim+"/stage", "token-a", map[string]any{"stage": "simulate"}); rec.Code != http.StatusOK {
		t.Fatalf("stage simulate = %d", rec.Code)
	}
	cookie := f.signIn(t, "token-a")
	set := func(id string, enabled bool, hdr map[string]string) (int, map[string]any) {
		rec := f.idReq(t, http.MethodPost, "/api/v1/policies/"+id+"/enabled", cookie, map[string]any{"enabled": enabled}, hdr)
		return rec.Code, decode(t, rec.Body)
	}

	code, body := set(on, false, reason(goodReason))
	stepUpRefusal(t, "switching off a live policy", code, body, "policy.disable")
	if enabled, _, _ := f.exportedRow(t, "Live rule"); !enabled {
		t.Error("a refused switch-off switched it off")
	}
	// Switching on, and switching off one that simulates, ask for nothing.
	if code, body := set(off, true, nil); code != http.StatusOK {
		t.Errorf("switching a policy on = %d %v", code, body)
	}
	if code, body := set(sim, false, nil); code != http.StatusOK {
		t.Errorf("switching off a simulating policy = %d %v", code, body)
	}

	f.enrolTOTP(t, cookie)
	if code, body := set(on, false, reason(goodReason)); code != http.StatusOK {
		t.Fatalf("switching off with step-up = %d %v", code, body)
	}
	if enabled, _, _ := f.exportedRow(t, "Live rule"); enabled {
		t.Error("still on after the step-up switch-off")
	}
	d := f.auditDetails(t, "policy.disable")
	if last := d[len(d)-1]; !strings.Contains(last, "Live rule: disabled") || !strings.Contains(last, `"step_up"`) {
		t.Errorf("policy.disable audit = %s", last)
	}
}

// The Stage menu: moving a policy that is on to a weaker stage asks.
func TestStagingALivePolicyDownAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	id := f.uploadPolicy(t, "Live rule", true)
	off := f.uploadPolicy(t, "Draft rule", false)
	cookie := f.signIn(t, "token-a")
	stage := func(id, to string, hdr map[string]string) (int, map[string]any) {
		rec := f.idReq(t, http.MethodPost, "/api/v1/policies/"+id+"/stage", cookie, map[string]any{"stage": to}, hdr)
		return rec.Code, decode(t, rec.Body)
	}

	for _, to := range []string{"notify", "simulate"} {
		code, body := stage(id, to, reason(goodReason))
		stepUpRefusal(t, "enforce -> "+to, code, body, "policy.stage_lower")
	}
	if _, s, _ := f.exportedRow(t, "Live rule"); s != "enforce" {
		t.Errorf("a refused stage change left it at %s", s)
	}
	// Staging a disabled policy down, and staging back up, ask for nothing.
	if code, body := stage(off, "simulate", nil); code != http.StatusOK {
		t.Errorf("staging a disabled policy down = %d %v", code, body)
	}
	if code, body := stage(off, "enforce", nil); code != http.StatusOK {
		t.Errorf("staging up = %d %v", code, body)
	}

	f.enrolTOTP(t, cookie)
	if code, body := stage(id, "notify", reason(goodReason)); code != http.StatusOK {
		t.Fatalf("enforce -> notify with step-up = %d %v", code, body)
	}
	// notify -> enforce is up: nothing asked even of a live policy. (The
	// factor is still fresh, but no reason is sent, so a step-up would 403.)
	if code, body := stage(id, "enforce", nil); code != http.StatusOK {
		t.Errorf("notify -> enforce = %d %v", code, body)
	}
	d := f.auditDetails(t, "policy.stage")
	var found bool
	for _, row := range d {
		if strings.Contains(row, `"weakens"`) && strings.Contains(row, `"step_up"`) && strings.Contains(row, "Live rule: stage enforce") {
			found = true
		}
	}
	if !found {
		t.Errorf("policy.stage audit = %v, want the step-up and what it weakened", d)
	}
}

// The editor's save: turning a live policy off, or lowering its verdict, asks.
func TestAnEditorSaveThatWeakensALivePolicyAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	id := f.uploadPolicy(t, "Live rule", true)
	cookie := f.signIn(t, "token-a")
	match := uploadMatch([]string{"browser_upload", "email"}, "aadhaar", []string{"*.dropbox.com", "*.box.com"})
	save := func(enabled bool, verdict string, hdr map[string]string) (int, map[string]any) {
		rec := f.idReq(t, http.MethodPut, "/api/v1/policies/"+id, cookie, map[string]any{
			"name": "Live rule", "severity": "high", "eval_order": 10, "enabled": enabled,
			"document": map[string]any{"match": match, "action": map[string]any{"verdict": verdict}},
		}, hdr)
		return rec.Code, decode(t, rec.Body)
	}

	code, body := save(false, "block", reason(goodReason))
	stepUpRefusal(t, "saving it disabled", code, body, "policy.update_weaken")
	code, body = save(true, "log", reason(goodReason))
	stepUpRefusal(t, "block -> log", code, body, "policy.update_weaken")
	if enabled, _, verdict := f.exportedRow(t, "Live rule"); !enabled || verdict != "block" {
		t.Errorf("a refused save changed it: enabled %v, verdict %s", enabled, verdict)
	}
	// The same rule saved again asks for nothing.
	if code, body := save(true, "block", nil); code != http.StatusOK {
		t.Errorf("an unchanged save = %d %v", code, body)
	}

	f.enrolTOTP(t, cookie)
	if code, body := save(true, "log", reason(goodReason)); code != http.StatusOK {
		t.Fatalf("block -> log with step-up = %d %v", code, body)
	}
	// log -> block is up: nothing asked (no reason sent).
	if code, body := save(true, "block", nil); code != http.StatusOK {
		t.Errorf("log -> block = %d %v", code, body)
	}
	d := f.auditDetails(t, "policy.update")
	var found bool
	for _, row := range d {
		if strings.Contains(row, "Live rule: verdict block -") && strings.Contains(row, `"step_up"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("policy.update audit = %v, want the step-up and what it weakened", d)
	}
}
