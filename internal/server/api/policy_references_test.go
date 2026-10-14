package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// A policy that names a detector, dataset or fingerprint this tenant does not
// have compiles, signs, ships to every agent, and never fires. Nothing tells
// the author: the rule sits on the Policies page looking enabled. These tests
// pin the refusal at save time, where the author can still fix the typo.

func referencing(data map[string]any) map[string]any {
	return map[string]any{
		"name": "a rule with a typo in it", "severity": "high", "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"browser_upload"}},
				map[string]any{"data": data},
			}},
			"action": map[string]any{"verdict": "warn"},
		},
	}
}

func TestADetectorThisDeploymentDoesNotHaveIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"detector": "aadhar"}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST = %d, want 400 for a misspelt detector (body %s)", rec.Code, rec.Body)
	}
	if body := rec.Body.String(); !strings.Contains(body, "aadhar") || !strings.Contains(body, "aadhaar") {
		t.Errorf("the refusal should name the bad detector and list the real ones: %s", body)
	}
}

func TestEveryBuiltInDetectorIsAccepted(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"aadhaar", "pan", "gstin", "ifsc", "in_bank_account", "upi_vpa",
		"payment_card", "email", "in_mobile", "aws_access_key", "private_key", "jwt", "macros_present"} {
		body := referencing(map[string]any{"detector": id})
		body["name"] = "detector " + id
		rec := f.postJSON(t, "/api/v1/policies", "token-a", body)
		if rec.Code != http.StatusCreated {
			t.Errorf("detector %q refused: %d %s", id, rec.Code, rec.Body)
		}
	}
}

func TestADatasetThatWasNeverUploadedIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"dataset": "custmers"}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST = %d, want 400 for a dataset nobody uploaded (body %s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "custmers") {
		t.Errorf("the refusal should name the dataset: %s", rec.Body)
	}

	csv, _ := customerCSV(3)
	if up := f.upload(t, "token-a", "customers", 3, csv); up.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", up.Code, up.Body)
	}
	rec = f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"dataset": "customers"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST = %d after uploading the dataset, want 201 (body %s)", rec.Code, rec.Body)
	}
}

// Another tenant's dataset is not this tenant's. Accepting the name would
// ship a rule that matches nothing here, and confirm the name exists there.
func TestAnotherTenantsDatasetDoesNotCount(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(3)
	if up := f.upload(t, "token-b", "customers", 3, csv); up.Code != http.StatusCreated {
		t.Fatalf("upload as tenant B = %d %s", up.Code, up.Body)
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"dataset": "customers"}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST as tenant A = %d, want 400: tenant B's dataset is not A's (body %s)", rec.Code, rec.Body)
	}
}

func TestAFingerprintThatWasNeverUploadedIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"fingerprint": "board-minuets"}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST = %d, want 400 for a fingerprint nobody uploaded (body %s)", rec.Code, rec.Body)
	}

	doc := strings.Repeat("The board resolved to approve the quarterly results and the dividend. ", 20)
	if up := f.uploadFingerprint(t, "token-a", "board-minutes", doc); up.Code != http.StatusCreated {
		t.Fatalf("fingerprint upload = %d %s", up.Code, up.Body)
	}
	rec = f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"fingerprint": "board-minutes"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST = %d after uploading the fingerprint, want 201 (body %s)", rec.Code, rec.Body)
	}
}

// The check sits in the evaluator's own tree walk, so a reference buried in an
// any or a not is caught the same as one at the top.
func TestABadReferenceInsideAnAnyOrNotIsRefused(t *testing.T) {
	f := newFixture(t)
	for name, match := range map[string]map[string]any{
		"inside any": {"any": []any{
			map[string]any{"data": map[string]any{"detector": "aadhaar"}},
			map[string]any{"data": map[string]any{"detector": "no_such_detector"}},
		}},
		"inside not": {"all": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"not": map[string]any{"data": map[string]any{"dataset": "nope"}}},
		}},
	} {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name": name, "severity": "low",
			"document": map[string]any{"match": match, "action": map[string]any{"verdict": "log"}},
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: POST = %d, want 400 (body %s)", name, rec.Code, rec.Body)
		}
	}
}

// Two policies with one name are refused by the database. The author must hear
// that as "the name is taken", not as an internal error they cannot act on.
func TestAPolicyNameAlreadyInUseIsAConflictNotAnInternalError(t *testing.T) {
	f := newFixture(t)
	first := referencing(map[string]any{"detector": "aadhaar"})
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", first); rec.Code != http.StatusCreated {
		t.Fatalf("first POST = %d %s", rec.Code, rec.Body)
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"detector": "pan"}))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second POST with the same name = %d, want 409 (body %s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "already") {
		t.Errorf("the refusal should say the name is taken: %s", rec.Body)
	}

	// Renaming another policy onto the taken name is the same mistake.
	other := referencing(map[string]any{"detector": "pan"})
	other["name"] = "a second rule"
	created := f.postJSON(t, "/api/v1/policies", "token-a", other)
	if created.Code != http.StatusCreated {
		t.Fatalf("second rule POST = %d %s", created.Code, created.Body)
	}
	id, _ := decode(t, created.Body)["ID"].(string)
	other["name"] = first["name"]
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+id, "token-a", other)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PUT renaming onto a taken name = %d, want 409 (body %s)", rec.Code, rec.Body)
	}

	// The same name in another tenant is fine: names are per tenant.
	if rec := f.postJSON(t, "/api/v1/policies", "token-b", first); rec.Code != http.StatusCreated {
		t.Fatalf("same name in tenant B = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

// Deleting a dataset an enabled policy matches on leaves that policy shipping
// to every agent and never firing -- the same failure the save-time check
// refuses, arriving by the other door.
func TestDeletingADatasetAnEnabledPolicyUsesIsRefused(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(3)
	if up := f.upload(t, "token-a", "customers", 3, csv); up.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", up.Code, up.Body)
	}
	body := referencing(map[string]any{"dataset": "customers"})
	body["name"] = "Customer records to the web"
	created := f.postJSON(t, "/api/v1/policies", "token-a", body)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body)
	}

	rec := f.do(t, http.MethodDelete, "/api/v1/datasets/customers", "token-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE = %d, want 409 while an enabled policy uses it (body %s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "Customer records to the web") {
		t.Errorf("the refusal should name the policy: %s", rec.Body)
	}

	// Disabled, it no longer ships, so the dataset may go.
	id, _ := decode(t, created.Body)["ID"].(string)
	if r := f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/enabled", "token-a",
		map[string]any{"enabled": false}); r.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", r.Code, r.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/datasets/customers", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("DELETE after disabling = %d, want 200 (body %s)", rec.Code, rec.Body)
	}

	// And turning the policy back on now is the same mistake as saving it.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/enabled", "token-a",
		map[string]any{"enabled": true})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enable with its dataset gone = %d, want 400 (body %s)", rec.Code, rec.Body)
	}
}

func TestDeletingAFingerprintAnEnabledPolicyUsesIsRefused(t *testing.T) {
	f := newFixture(t)
	doc := strings.Repeat("The board resolved to approve the quarterly results and the dividend. ", 20)
	if up := f.uploadFingerprint(t, "token-a", "board-minutes", doc); up.Code != http.StatusCreated {
		t.Fatalf("fingerprint upload = %d %s", up.Code, up.Body)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a",
		referencing(map[string]any{"fingerprint": "board-minutes"})); rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/fingerprints/board-minutes", "token-a"); rec.Code != http.StatusConflict {
		t.Fatalf("DELETE = %d, want 409 while an enabled policy uses it (body %s)", rec.Code, rec.Body)
	}
}

// Found end to end: an editor-made rule on ABHA numbers carried a minimum
// confidence of 0.8; an ABHA match scores 0.7, and the rule never fired.
func TestAMinimumConfidenceTheDetectorCannotReachIsRefused(t *testing.T) {
	f := newFixture(t)
	body := referencing(map[string]any{"detector": "pan", "min_confidence": 0.8})
	rec := f.postJSON(t, "/api/v1/policies", "token-a", body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST = %d, want 400 for a minimum PAN can never reach (body %s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "at most 0.70") {
		t.Errorf("the refusal should say how high the detector goes: %s", rec.Body)
	}

	body = referencing(map[string]any{"detector": "pan", "min_confidence": 0.7})
	body["name"] = "pan at its ceiling"
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", body); rec.Code != http.StatusCreated {
		t.Fatalf("POST at the ceiling = %d %s, want 201", rec.Code, rec.Body)
	}
}
