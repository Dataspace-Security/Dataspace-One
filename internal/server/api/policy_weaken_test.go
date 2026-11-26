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
