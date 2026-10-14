package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// An organisation's own detectors: keyword lists and patterns its admins
// define, shipped to the fleet in the signed bundle, usable in policies.

func falconDetector() map[string]any {
	return map[string]any{
		"slug": "project_falcon", "name": "Project Falcon (acquisition)",
		"keywords": []string{"Project Falcon", "FALCON-DEAL"},
		"label":    "RESTRICTED",
	}
}

func TestAnAdminDefinesAKeywordDetectorAndAnyoneCanSeeIt(t *testing.T) {
	f := newFixture(t)
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", falconDetector())
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"id":"custom_project_falcon"`) {
		t.Errorf("the response should give the id policies use: %s", rec.Body)
	}
	if f.countAudit(t, "detector.put") != 1 {
		t.Error("defining a detector was not audited")
	}

	list := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a-auditor")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Project Falcon") {
		t.Fatalf("auditor list = %d %s", list.Code, list.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a-analyst", falconDetector()); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403: defining detectors changes what the fleet treats as sensitive", rec.Code)
	}
	// Another tenant sees nothing of it.
	if rec := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-b"); strings.Contains(rec.Body.String(), "Falcon") {
		t.Errorf("tenant B sees tenant A's detector: %s", rec.Body)
	}
}

func TestADetectorThatCannotWorkIsRefused(t *testing.T) {
	f := newFixture(t)
	for name, body := range map[string]map[string]any{
		"keywords and a pattern":            {"slug": "x_one", "name": "x", "keywords": []string{"a"}, "pattern": "a"},
		"neither":                           {"slug": "x_one", "name": "x"},
		"a pattern that does not compile":   {"slug": "x_one", "name": "x", "pattern": "(unclosed"},
		"a pattern matching nothing at all": {"slug": "x_one", "name": "x", "pattern": "a*"},
		"an unknown label":                  {"slug": "x_one", "name": "x", "keywords": []string{"a"}, "label": "SECRET"},
		"a bad slug":                        {"slug": "Has Spaces", "name": "x", "keywords": []string{"a"}},
		"no name":                           {"slug": "x_one", "name": " ", "keywords": []string{"a"}},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: PUT = %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
}

// "Try it" runs a draft on sample text without saving it, so an admin sees
// what it catches before the fleet does.
func TestADraftDetectorCanBeTriedOnSampleText(t *testing.T) {
	f := newFixture(t)
	body := falconDetector()
	body["sample"] = "Board pack: Project Falcon term sheet. Not the falconry club."
	rec := f.postJSON(t, "/api/v1/detectors/custom/try", "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("try = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["matches"] != float64(1) || got["label"] != "RESTRICTED" {
		t.Errorf("try = %v, want 1 match and RESTRICTED", got)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a"); strings.Contains(rec.Body.String(), "Falcon") {
		t.Error("trying a draft saved it")
	}
}

func TestPoliciesUseTheirTenantsDetectorsAndTheBundleCarriesThem(t *testing.T) {
	f := newFixture(t)
	rule := referencing(map[string]any{"detector": "custom_project_falcon"})
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", rule); rec.Code != http.StatusBadRequest {
		t.Fatalf("a rule on an undefined custom detector = %d, want 400", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", falconDetector()); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", rule); rec.Code != http.StatusCreated {
		t.Fatalf("a rule on a defined custom detector = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{}); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	conn := f.env.AdminConn(t)
	var payload string
	if err := conn.QueryRow(context.Background(),
		`select convert_from(payload, 'UTF8') from policy_bundles where tenant_id = $1 order by version desc limit 1`,
		f.tenantA.ID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, `"custom_project_falcon"`) || !strings.Contains(payload, "Project Falcon") {
		t.Errorf("the published bundle does not carry the detector: %.400s", payload)
	}
	// Tenant B cannot use tenant A's detector.
	if rec := f.postJSON(t, "/api/v1/policies", "token-b", rule); rec.Code != http.StatusBadRequest {
		t.Errorf("tenant B's rule on A's detector = %d, want 400", rec.Code)
	}
}

func TestADetectorInUseCannotBeDeleted(t *testing.T) {
	f := newFixture(t)
	f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", falconDetector())
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"detector": "custom_project_falcon"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}
	del := f.do(t, http.MethodDelete, "/api/v1/detectors/custom/project_falcon", "token-a")
	if del.Code != http.StatusConflict || !strings.Contains(del.Body.String(), "a rule with a typo in it") {
		t.Fatalf("delete in use = %d %s, want 409 naming the policy", del.Code, del.Body)
	}
	id, _ := decode(t, rec.Body)["ID"].(string)
	f.postJSON(t, "/api/v1/policies/"+id+"/enabled", "token-a", map[string]any{"enabled": false})
	if del := f.do(t, http.MethodDelete, "/api/v1/detectors/custom/project_falcon", "token-a"); del.Code != http.StatusOK {
		t.Fatalf("delete after disabling = %d %s", del.Code, del.Body)
	}
}
