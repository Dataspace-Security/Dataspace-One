package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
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

// A create never replaces a detector, and an edit made from a stale read is
// refused: two admins in two tabs cannot overwrite each other (L8).
func TestCustomDetectorCreateNeverOverwritesAndEditsCarryAPrecondition(t *testing.T) {
	f := newFixture(t)
	create := falconDetector()
	create["create"] = true
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var first struct {
		UpdatedAt string `json:"updated_at"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&first)

	// A second create with the same slug is refused and writes nothing.
	again := falconDetector()
	again["create"] = true
	again["keywords"] = []string{"Something else"}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", again)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"custom_detector_exists"`) {
		t.Fatalf("duplicate create = %d %s, want 409 custom_detector_exists", rec.Code, rec.Body)
	}
	if list := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a"); strings.Contains(list.Body.String(), "Something else") {
		t.Fatalf("the refused create overwrote the detector: %s", list.Body)
	}

	edit := func(keyword, expected string) int {
		t.Helper()
		body := falconDetector()
		body["keywords"] = []string{keyword}
		body["expected_updated_at"] = expected
		return f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", body).Code
	}
	// Admin 1 edits from the read; admin 2, from the same read, is refused.
	if code := edit("FALCON-ONE", first.UpdatedAt); code != http.StatusOK {
		t.Fatalf("first edit = %d", code)
	}
	if code := edit("FALCON-TWO", first.UpdatedAt); code != http.StatusConflict {
		t.Fatalf("stale edit = %d, want 409", code)
	}
	list := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a")
	if !strings.Contains(list.Body.String(), "FALCON-ONE") || strings.Contains(list.Body.String(), "FALCON-TWO") {
		t.Fatalf("stale edit wrote: %s", list.Body)
	}
	// An edit of a detector that no longer exists is a 404, not a create.
	gone := map[string]any{
		"slug": "never_made", "name": "Never made", "keywords": []string{"x"},
		"expected_updated_at": first.UpdatedAt,
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", gone); rec.Code != http.StatusNotFound {
		t.Fatalf("edit of a missing detector = %d, want 404: %s", rec.Code, rec.Body)
	}
	// Two saves were made (the create and one edit), and each was audited.
	if n := f.countAudit(t, "detector.put"); n != 2 {
		t.Fatalf("audit rows = %d, want 2", n)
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

// The list carries what the devices report: a detector an older agent could
// not run shows "rejected on N devices" with that device's reason, and the
// content-feature state the console's KEK line reads.
func TestTheListCarriesDeviceRejectionsAndContentFeatures(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", falconDetector()); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	for _, machine := range []string{"OLD-1", "OLD-2"} {
		d, err := f.env.DB.EnrollDevice(ctx, store.Device{
			TenantID: f.tenantA.ID, MachineID: machine, Hostname: machine, OS: "windows",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, d.ID, time.Now(), 1, store.DeviceHealth{
			CustomRejected: map[string]string{"custom_project_falcon": "unsupported regex feature"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var got struct {
		Detectors []struct {
			ID       string `json:"id"`
			Rejected *struct {
				Devices int    `json:"devices"`
				Reason  string `json:"reason"`
			} `json:"rejected"`
		} `json:"detectors"`
		ContentFeatures map[string]bool `json:"content_features"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Detectors) != 1 || got.Detectors[0].Rejected == nil ||
		got.Detectors[0].Rejected.Devices != 2 ||
		got.Detectors[0].Rejected.Reason != "unsupported regex feature" {
		t.Errorf("detectors = %+v, want custom_project_falcon rejected on 2 devices", got.Detectors)
	}
	// The fixture has a KEK, so everything ships.
	for _, k := range []string{"key_encryption_key", "custom_detectors", "datasets", "fingerprints"} {
		if !got.ContentFeatures[k] {
			t.Errorf("content_features[%q] = false on a deployment with a KEK: %v", k, got.ContentFeatures)
		}
	}

	// Tenant B's list says nothing about tenant A's devices.
	if rec := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-b"); strings.Contains(rec.Body.String(), "unsupported regex") {
		t.Errorf("tenant B sees tenant A's device report: %s", rec.Body)
	}
}

// Without a key encryption key the server builds no bundle, dataset or
// fingerprint service, and content_features says so -- the same fields.
func TestContentFeaturesFollowTheServicesAKEKEnables(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Sealer, o.Bundles, o.Datasets, o.Fingerprints = nil, nil, nil, nil
	})
	rec := f.do(t, http.MethodGet, "/api/v1/detectors/custom", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var got struct {
		ContentFeatures map[string]bool `json:"content_features"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"key_encryption_key", "custom_detectors", "datasets", "fingerprints"} {
		v, ok := got.ContentFeatures[k]
		if !ok || v {
			t.Errorf("content_features[%q] = %v (present %v), want false without a KEK", k, v, ok)
		}
	}
	// And the behaviour agrees: a dataset upload is refused.
	if rec := f.do(t, http.MethodPost, "/api/v1/datasets?name=x", "token-a"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("dataset upload without a KEK = %d, want 503", rec.Code)
	}
}
