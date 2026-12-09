package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func (f *fixture) putJSONBody(t *testing.T, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// Baselines: anyone in the workspace reads them; editing and approving a
// remediation is baseline.manage, and every approval is in the audit log.
func TestBaselineRoutesAndRemediationApproval(t *testing.T) {
	f := newFixture(t)
	dev := f.firstDevice(t)
	ctx := context.Background()

	if rec := f.do(t, http.MethodGet, "/api/v1/baselines/catalog", "token-a-analyst"); rec.Code != http.StatusOK {
		t.Fatalf("catalog = %d %s", rec.Code, rec.Body)
	}
	level1 := map[string]any{"name": "Windows L1", "os": "windows", "builtin": "level1"}
	if rec := f.postJSON(t, "/api/v1/baselines", "token-a-analyst", level1); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst create = %d", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/baselines", "token-a", level1)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var b store.ConfigBaseline
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || len(b.Rules) < 3 {
		t.Fatalf("baseline = %s", rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/baselines", "token-a", map[string]any{"name": "bad", "os": "windows",
		"rules": []map[string]any{{"id": "linux.disk.encryption"}}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("foreign rule = %d", rec.Code)
	}
	if rec := f.putJSONBody(t, "/api/v1/baselines/"+b.ID.String(), "token-a", map[string]any{"name": "Windows L1 (desktops)"}); rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/baselines", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Fatalf("list = %d", rec.Code)
	}

	approve := map[string]any{"rule_id": "win.smbv1.disabled", "action": "remediate", "device_ids": []string{dev.String()}, "reason": "CIS 18.3.3"}
	if rec := f.postJSON(t, "/api/v1/baselines/remediations", "token-a-analyst", approve); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst approve = %d", rec.Code)
	}
	noReason := map[string]any{"rule_id": "win.smbv1.disabled", "action": "remediate", "device_ids": []string{dev.String()}}
	if rec := f.postJSON(t, "/api/v1/baselines/remediations", "token-a", noReason); rec.Code != http.StatusBadRequest {
		t.Fatalf("no reason = %d", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/baselines/remediations", "token-a", approve); rec.Code != http.StatusCreated {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	entries, err := f.env.DB.ListAuditEntries(ctx, f.tenantA.ID, store.AuditFilter{Action: "baseline.remediation_approved"})
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit = %d (%v)", len(entries), err)
	}
	// The approval is in the device's ops document input.
	doc, err := f.env.DB.BaselineFor(ctx, f.tenantA.ID, dev)
	if err != nil || doc == nil || len(doc.Orders) != 1 || doc.Orders[0].RuleID != "win.smbv1.disabled" {
		t.Fatalf("document = %+v (%v)", doc, err)
	}
	for _, path := range []string{"/api/v1/baselines/remediations", "/api/v1/baselines/compliance", "/api/v1/baselines/drift"} {
		if rec := f.do(t, http.MethodGet, path, "token-a-analyst"); rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	// Another workspace sees none of it.
	if rec := f.do(t, http.MethodGet, "/api/v1/baselines", "token-b"); rec.Code == http.StatusOK {
		var body map[string][]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if len(body["baselines"]) != 0 {
			t.Fatalf("tenant B sees %d baselines", len(body["baselines"]))
		}
	}
}

func TestNativePackageAndWindowsChannelRoutes(t *testing.T) {
	pf := newPatchFixture(t)
	native := map[string]any{"source": "apt", "name": "openssl", "version": "3.0.2-0ubuntu1.15", "severity": "important"}
	if rec := pf.postJSON(t, "/api/v1/patch/native-packages", "token-a-analyst", native); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst native = %d", rec.Code)
	}
	rec := pf.postJSON(t, "/api/v1/patch/native-packages", "token-a", native)
	if rec.Code != http.StatusCreated {
		t.Fatalf("native = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["kind"] != "native" || body["state"] != "quarantined" {
		t.Fatalf("package = %v", body)
	}
	native["version"] = "-y"
	if rec := pf.postJSON(t, "/api/v1/patch/native-packages", "token-a", native); rec.Code != http.StatusBadRequest {
		t.Fatalf("option as version = %d %s", rec.Code, rec.Body)
	}

	settings := map[string]any{"wufb_enabled": true, "configmgr_defer_os": true,
		"rings": []map[string]int{{"quality_days": 0, "feature_days": 0}, {"quality_days": 2, "feature_days": 30},
			{"quality_days": 4, "feature_days": 60}, {"quality_days": 7, "feature_days": 90}, {"quality_days": 10, "feature_days": 120}}}
	if rec := pf.putJSONBody(t, "/api/v1/patch/settings/windows-channels", "token-a-analyst", settings); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst settings = %d", rec.Code)
	}
	if rec := pf.putJSONBody(t, "/api/v1/patch/settings/windows-channels", "token-a", settings); rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/settings/windows-channels", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("get settings = %d", rec.Code)
	}
	if s := decode(t, rec.Body)["settings"].(map[string]any); s["wufb_enabled"] != true || s["configmgr_defer_os"] != true {
		t.Fatalf("settings = %v", s)
	}
}
