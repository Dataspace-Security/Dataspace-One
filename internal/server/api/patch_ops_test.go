package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The routes of patch_ops.go keep the tenant and role gates.

func TestPatchOpsRoutesGateRolesAndTenants(t *testing.T) {
	pf := newPatchFixture(t)
	now := time.Now().UTC()
	blackout := map[string]any{"name": "freeze", "timezone": "UTC",
		"starts_local": now.Add(-time.Hour).Format("2006-01-02T15:04"), "ends_local": now.Add(time.Hour).Format("2006-01-02T15:04")}
	if rec := pf.postJSON(t, "/api/v1/patch/blackouts", "token-a-analyst", blackout); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst creates a blackout = %d", rec.Code)
	}
	if rec := pf.postJSON(t, "/api/v1/patch/blackouts", "token-a", blackout); rec.Code != http.StatusCreated {
		t.Fatalf("admin creates a blackout = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Blackouts []struct {
			Name      string `json:"name"`
			ActiveNow bool   `json:"active_now"`
		} `json:"blackouts"`
	}
	rec := pf.do(t, http.MethodGet, "/api/v1/patch/blackouts", "token-a-analyst")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Blackouts) != 1 || !list.Blackouts[0].ActiveNow {
		t.Fatalf("list = %s (%v)", rec.Body, err)
	}

	// Device stop and the stops summary.
	path := "/api/v1/patch/devices/" + pf.device.String() + "/install-halt"
	if rec := pf.postJSON(t, path, "token-a", map[string]any{"halt": true, "reason": "investigating"}); rec.Code != http.StatusNoContent {
		t.Fatalf("device stop = %d %s", rec.Code, rec.Body)
	}
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/stops", "token-a-analyst")
	var stops struct {
		Global  bool             `json:"global"`
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stops); err != nil || stops.Global || len(stops.Devices) != 1 {
		t.Fatalf("stops = %s", rec.Body)
	}

	// Reading a recovery key is not an administrator's by default.
	keyPath := "/api/v1/encryption/devices/" + pf.device.String() + "/keys/" + uuid.NewString() + "/read"
	if rec := pf.postJSON(t, keyPath, "token-a", map[string]any{"reason": "locked out"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin reads a recovery key = %d", rec.Code)
	}
	// Opening a diagnostics bundle needs its permission (an admin has it);
	// an analyst does not.
	if rec := pf.postJSON(t, "/api/v1/patch/diagnostics/"+uuid.NewString()+"/open", "token-a-analyst",
		map[string]any{"reason": "x"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst opens diagnostics = %d", rec.Code)
	}
	if rec := pf.postJSON(t, "/api/v1/patch/diagnostics/"+uuid.NewString()+"/open", "token-a",
		map[string]any{"reason": "x"}); rec.Code == http.StatusForbidden {
		t.Fatalf("an admin may open diagnostics = %d %s", rec.Code, rec.Body)
	}

	// Tenant B sees none of tenant A's.
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/blackouts", "token-b")
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Blackouts) != 0 {
			t.Fatalf("tenant B sees A's blackouts: %s", rec.Body)
		}
	}

	// The dead-letter queue answers, empty.
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/dead-letters", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("dead letters = %d %s", rec.Code, rec.Body)
	}
	// Self-service: publish the fixture's approved package and list it.
	if rec := pf.postJSON(t, "/api/v1/patch/catalogue-apps", "token-a", map[string]any{"package_id": pf.pkgID, "name": "Tool"}); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	rec = pf.do(t, http.MethodGet, "/api/v1/patch/catalogue-apps", "token-a-analyst")
	var apps struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &apps); err != nil || len(apps.Apps) != 1 {
		t.Fatalf("apps = %s", rec.Body)
	}
}
