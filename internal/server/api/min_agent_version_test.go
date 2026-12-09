package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// PRD Part I / Rule 21: a minimum supported agent version, platform-wide and
// per tenant. Agents below the one in effect are shown as unsupported.
func TestMinimumAgentVersionMarksOldAgentsUnsupported(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devA := f.deviceOf(t, f.tenantA)
	devB := f.deviceOf(t, f.tenantB)
	for _, d := range []struct {
		tenant, device any
	}{{f.tenantA.ID, devA.ID}, {f.tenantB.ID, devB.ID}} {
		if _, err := f.env.AdminConn(t).Exec(ctx,
			`update devices set agent_version = '1.2.0' where tenant_id = $1 and id = $2`, d.tenant, d.device); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, devA.ID, time.Now(), 0, store.DeviceHealth{ExtensionOK: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantB.ID, devB.ID, time.Now(), 0, store.DeviceHealth{ExtensionOK: true}); err != nil {
		t.Fatal(err)
	}

	unsupported := func(token string) bool {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/devices/coverage", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("coverage = %d %s", rec.Code, rec.Body)
		}
		for _, d := range decode(t, rec.Body)["devices"].([]any) {
			for _, g := range d.(map[string]any)["gaps"].([]any) {
				if g.(map[string]any)["kind"] == "unsupported_agent" {
					return true
				}
			}
		}
		return false
	}
	put := func(v any) map[string]any {
		t.Helper()
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/coverage/settings", "token-a",
			map[string]any{"silent_hours": 24, "min_agent_version": v})
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT min_agent_version %v = %d %s", v, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}

	if unsupported("token-a") {
		t.Fatal("no minimum set, yet a device is unsupported")
	}
	for _, bad := range []string{"latest", "1.3.0-rc1"} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/coverage/settings", "token-a",
			map[string]any{"silent_hours": 24, "min_agent_version": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("min_agent_version %q = %d", bad, rec.Code)
		}
	}

	if body := put("1.3.0"); body["min_agent_version"] != "1.3.0" || body["effective_min_agent_version"] != "1.3.0" {
		t.Fatalf("settings after PUT = %v", body)
	}
	if !unsupported("token-a") {
		t.Fatal("agent 1.2.0 under a 1.3.0 minimum is not shown as unsupported")
	}
	if unsupported("token-b") {
		t.Fatal("tenant A's minimum reached tenant B")
	}

	// The platform's floor applies to every tenant, and a tenant's lower
	// setting does not undercut it.
	if err := agentversion.SetPlatformMinimum("1.4.0"); err != nil {
		t.Fatal(err)
	}
	defer agentversion.SetPlatformMinimum("")
	if !unsupported("token-b") {
		t.Fatal("the platform minimum does not apply to tenant B")
	}
	rec := f.do(t, http.MethodGet, "/api/v1/coverage/settings", "token-a")
	if body := decode(t, rec.Body); body["platform_min_agent_version"] != "1.4.0" || body["effective_min_agent_version"] != "1.4.0" {
		t.Fatalf("settings with a platform minimum = %v", body)
	}
	_ = agentversion.SetPlatformMinimum("")

	// Cleared: supported again. Audited each time.
	put("")
	if unsupported("token-a") {
		t.Fatal("minimum cleared, still unsupported")
	}
	var audited int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'coverage.configure'
		   and detail::jsonb ? 'min_agent_version_to'`, f.tenantA.ID).Scan(&audited); err != nil || audited != 2 {
		t.Errorf("audit rows = %d, %v", audited, err)
	}
}
