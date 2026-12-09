package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// PRD 38: the folders, sites and break times a workspace's agents must not
// watch are set by an administrator, audited, and reach every device in the
// signed bundle -- including after a restore of older policy.

func TestMonitoringExclusionsReachTheSignedBundle(t *testing.T) {
	f := newFixture(t)
	path := "/api/v1/privacy/monitoring-exclusions"
	scope := map[string]any{
		"paths": []string{"Personal", "/home/shared/HR-private"},
		"hosts": []string{"NetBanking.Bank.example", "*.health.example"},
		"windows": []map[string]any{
			{"days": []string{"mon", "tue", "wed", "thu", "fri"}, "start": "13:00", "end": "14:00"},
		},
	}

	// Analysts read it; only policy publishers change it.
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a-analyst", scope); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403", rec.Code)
	}
	for name, bad := range map[string]map[string]any{
		"a whole disk":   {"paths": []string{"/"}},
		"a bad site":     {"hosts": []string{"not a site"}},
		"a bad window":   {"windows": []map[string]any{{"start": "13:00", "end": "13:00"}}},
		"an unknown day": {"windows": []map[string]any{{"days": []string{"funday"}, "start": "1:00", "end": "2:00"}}},
	} {
		if rec := f.sendJSON(t, http.MethodPut, path, "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, rec.Code)
		}
	}

	rec := f.sendJSON(t, http.MethodPut, path, "token-a", scope)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	var saved policy.MonitoringScope
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Hosts) != 2 || saved.Hosts[0] != "netbanking.bank.example" || len(saved.Windows) != 1 {
		t.Errorf("saved = %+v", saved)
	}
	got := f.do(t, http.MethodGet, path, "token-a-analyst")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "HR-private") {
		t.Errorf("GET = %d %s", got.Code, got.Body)
	}
	if entries := f.auditActions(t, f.tenantA.ID, "privacy.monitoring_exclusions"); len(entries) != 1 {
		t.Errorf("audited %d times, want 1", len(entries))
	}

	// The bundle every device verifies carries it.
	b := f.publishAndRead(t)
	if b.MonitoringExclusions == nil || len(b.MonitoringExclusions.Paths) != 2 ||
		b.MonitoringExclusions.Hosts[1] != "*.health.example" {
		t.Fatalf("bundle scope = %+v", b.MonitoringExclusions)
	}

	// Emptied: the bundle carries none.
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("clear = %d %s", rec.Code, rec.Body)
	}
	if b := f.publishAndRead(t); b.MonitoringExclusions != nil {
		t.Errorf("an empty scope is still in the bundle: %+v", b.MonitoringExclusions)
	}
}
