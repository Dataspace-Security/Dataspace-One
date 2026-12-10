package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Infrastructure patching routes: who may register a device, that its
// credential never comes back, tenant isolation, and the two-person rule
// on a change.
func TestInfraRoutesPermissionsSecretsAndTwoPersonRule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	fw := map[string]any{"kind": "fortigate", "role": "firewall", "name": "edge-fw", "address": "10.0.0.1",
		"secret": "very-secret-api-token"}
	if rec := f.postJSON(t, "/api/v1/infra/targets", "token-a-analyst", fw); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst register = %d", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/infra/targets", "token-a", fw)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "very-secret-api-token") {
		t.Fatal("the credential came back in the response")
	}
	var target struct {
		ID       uuid.UUID `json:"id"`
		Recovery struct {
			Method string `json:"method"`
		} `json:"recovery"`
	}
	json.Unmarshal(rec.Body.Bytes(), &target)
	if target.Recovery.Method == "" {
		t.Fatal("no vendor recovery declared on the device")
	}
	rec = f.do(t, http.MethodGet, "/api/v1/infra/targets", "token-a-auditor")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "edge-fw") || strings.Contains(rec.Body.String(), "very-secret") {
		t.Fatalf("auditor list = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/infra/targets", "token-b"); strings.Contains(rec.Body.String(), "edge-fw") {
		t.Fatal("another tenant sees the device")
	}

	if rec := f.postJSON(t, "/api/v1/infra/advisories", "token-a", map[string]any{"product": "fortios", "platform": "7.2",
		"fixed_in": "7.2.6", "cves": []string{"CVE-2024-21762"}, "severity": "critical"}); rec.Code != http.StatusOK {
		t.Fatalf("advisory = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/infra/summary", "token-a-analyst"); rec.Code != http.StatusOK {
		t.Fatalf("summary = %d", rec.Code)
	}

	window := uuid.New()
	err := f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into patch_maintenance_windows (id, tenant_id, name, days, window_start, window_end,
			timezone, created_by) values ($1,$2,'Sunday night','["sun"]','01:00','04:00','UTC','test')`, window, f.tenantA.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	change := map[string]any{"category": "network", "title": "FortiOS 7.2.6", "target_version": "7.2.6",
		"target_ids": []uuid.UUID{target.ID}, "window_id": window, "reason": "CVE-2024-21762 is exploited",
		"recovery": map[string]any{"method": "Boot the alternate partition", "limitations": "Only if it still holds 7.2.5"}}
	if rec := f.postJSON(t, "/api/v1/infra/changes", "token-a-analyst", change); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst request = %d", rec.Code)
	}
	noRecovery := map[string]any{}
	for k, v := range change {
		noRecovery[k] = v
	}
	delete(noRecovery, "recovery")
	if rec := f.postJSON(t, "/api/v1/infra/changes", "token-a", noRecovery); rec.Code != http.StatusBadRequest {
		t.Fatalf("change without a declared recovery = %d", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/infra/changes", "token-a", change)
	if rec.Code != http.StatusCreated {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	var c struct {
		ID     uuid.UUID `json:"id"`
		Status string    `json:"status"`
	}
	json.Unmarshal(rec.Body.Bytes(), &c)
	if rec := f.postJSON(t, "/api/v1/infra/changes/"+c.ID.String()+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("self-approval = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/infra/changes/"+c.ID.String()+"/approve", "token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst approval = %d", rec.Code)
	}
	var n int
	f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from audit_log where action in ('infra.target_registered', 'infra.change_requested')`).Scan(&n)
	})
	if n != 2 {
		t.Fatalf("audit rows = %d", n)
	}
}
