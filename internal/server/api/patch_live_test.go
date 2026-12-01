package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Patching live: the compliance figure is one number on every route that
// shows it, and the new routes keep the tenant, product and role gates.

func (pf *patchFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if err := pf.env.DB.InTenant(context.Background(), pf.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}); err != nil {
		t.Fatalf("exec: %v", err)
	}
}

func (pf *patchFixture) queryRow(t *testing.T, q string, dest ...any) {
	t.Helper()
	if err := pf.env.DB.InTenant(context.Background(), pf.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, q).Scan(dest...)
	}); err != nil {
		t.Fatalf("query: %v", err)
	}
}

func (pf *patchFixture) compliance(t *testing.T, path string) map[string]any {
	t.Helper()
	rec := pf.do(t, http.MethodGet, path, "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if path == "/api/v1/patch/compliance" {
		return body
	}
	c, ok := body["compliance"].(map[string]any)
	if !ok {
		t.Fatalf("GET %s has no compliance block: %s", path, rec.Body)
	}
	return c
}

func TestPatchComplianceIsOneFigureEverywhere(t *testing.T) {
	pf := newPatchFixture(t)
	same := func(stage string) map[string]any {
		t.Helper()
		a := pf.compliance(t, "/api/v1/patch/compliance")
		for _, path := range []string{"/api/v1/patch/updates", "/api/v1/patch/needed"} {
			b := pf.compliance(t, path)
			for _, k := range []string{"percent", "compliant", "total", "unknown", "missing"} {
				if a[k] != b[k] {
					t.Fatalf("%s: %s differs: compliance %v, %s %v", stage, k, a[k], path, b[k])
				}
			}
		}
		return a
	}
	before := same("no inventory")
	if before["compliant"].(float64) != 0 || before["total"].(float64) < 1 {
		t.Fatalf("no device can be compliant without an inventory: %v", before)
	}

	// The device reports an inventory that shows the approved KB.
	inv, _ := json.Marshal([]map[string]string{{"kind": "kb", "id": "KB1", "name": "KB1"}})
	pf.exec(t, `update patch_endpoints set inventory = $2, inventory_at = $3 where endpoint_id = $1`,
		pf.device.String(), string(inv), time.Now().UTC().Format(time.RFC3339Nano))
	after := same("inventory shows the patch")
	if after["compliant"].(float64) != 1 {
		t.Fatalf("after the inventory: %v", after)
	}

	// Tenant B does not hold Patcher: refused, not empty.
	if rec := pf.do(t, http.MethodGet, "/api/v1/patch/compliance", "token-b"); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant without Patcher = %d", rec.Code)
	}
	// Device page read.
	if rec := pf.do(t, http.MethodGet, "/api/v1/patch/devices/"+pf.device.String(), "token-a-analyst"); rec.Code != http.StatusOK {
		t.Fatalf("device status = %d %s", rec.Code, rec.Body)
	}
}

func TestPatchLiveWritesNeedTheirPermission(t *testing.T) {
	pf := newPatchFixture(t)
	rule := map[string]any{"name": "Critical to pilot", "enabled": true, "severities": []string{"critical"},
		"delay_hours": 24, "max_ring": 0}
	if rec := pf.sendJSON(t, http.MethodPost, "/api/v1/patch/rules", "token-a-analyst", rule); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst created a rule: %d", rec.Code)
	}
	if rec := pf.sendJSON(t, http.MethodPost, "/api/v1/patch/rules", "token-a", rule); rec.Code != http.StatusCreated {
		t.Fatalf("admin rule = %d %s", rec.Code, rec.Body)
	}
	if rec := pf.do(t, http.MethodGet, "/api/v1/patch/rules", "token-a-analyst"); rec.Code != http.StatusOK {
		t.Fatalf("list rules = %d", rec.Code)
	}
	reboot := map[string]any{"mode": "deferrable", "max_deferrals": 2, "max_defer_hours": 24}
	if rec := pf.sendJSON(t, http.MethodPut, "/api/v1/patch/settings/reboot", "token-a-analyst", reboot); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst changed the reboot policy: %d", rec.Code)
	}
	if rec := pf.sendJSON(t, http.MethodPut, "/api/v1/patch/settings/reboot", "token-a", reboot); rec.Code != http.StatusOK {
		t.Fatalf("admin reboot policy = %d %s", rec.Code, rec.Body)
	}
	control := map[string]any{"package_id": pf.pkgID, "control": "app_disabled", "owner": "IT",
		"review_date": time.Now().AddDate(0, 1, 0).Format("2006-01-02")}
	if rec := pf.sendJSON(t, http.MethodPost, "/api/v1/patch/controls", "token-a", control); rec.Code != http.StatusCreated {
		t.Fatalf("control = %d %s", rec.Code, rec.Body)
	}
	if rec := pf.sendJSON(t, http.MethodPost, "/api/v1/patch/controls", "token-b", control); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant B wrote into the register: %d", rec.Code)
	}
}

func TestPatchExpediteGoesBehindChangeApproval(t *testing.T) {
	pf := newPatchFixture(t)
	feed := []byte(`{"catalogVersion":"t","vulnerabilities":[{"cveID":"CVE-2026-4242","dueDate":"2026-12-31"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/patch/kev", bytes.NewReader(feed))
	req.Header.Set("Authorization", "Bearer token-a")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	pf.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("kev import = %d %s", rec.Code, rec.Body)
	}
	// Not KEV-listed yet: refused before any request is filed.
	path := "/api/v1/patch/packages/" + pf.pkgID + "/expedite"
	expedite := pf.postJSON(t, path, "token-a", map[string]string{"reason": "exploited in the wild"})
	if expedite.Code != http.StatusConflict {
		t.Fatalf("non-KEV expedite = %d %s", expedite.Code, expedite.Body)
	}
	// The console shows this body verbatim: it must read as the reason, not
	// as a Go error type with its sentinel prefix.
	var body map[string]string
	if err := json.Unmarshal(expedite.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal 409 body: %v", err)
	}
	for _, prefix := range []string{"patch: conflict: ", "patch: not found: ", "patch: invalid: ", "patch: forbidden: "} {
		if strings.HasPrefix(body["error"], prefix) {
			t.Fatalf("409 leaks the Go sentinel prefix: %q", body["error"])
		}
	}
	if rec := pf.sendJSON(t, http.MethodPut, "/api/v1/patch/packages/"+pf.pkgID+"/meta", "token-a",
		map[string]any{"cves": []string{"CVE-2026-4242"}}); rec.Code != http.StatusOK {
		t.Fatalf("meta = %d %s", rec.Code, rec.Body)
	}
	if rec := pf.sendJSON(t, http.MethodPut, "/api/v1/change-approvals/settings", "token-a",
		map[string]string{"action": "patch.expedite", "mode": "two_person"}); rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	rec = pf.postJSON(t, path, "token-a", map[string]string{"reason": "exploited in the wild, ransomware"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("gated expedite = %d %s", rec.Code, rec.Body)
	}
	var n int
	pf.queryRow(t, `select count(*) from change_approvals where action = 'patch.expedite' and status = 'pending'`, &n)
	if n != 1 {
		t.Fatalf("pending requests = %d", n)
	}
	pf.queryRow(t, `select count(*) from patch_deployments where source = 'expedite'`, &n)
	if n != 0 {
		t.Fatal("expedited before the second person approved")
	}
}
