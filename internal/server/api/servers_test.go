package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Servers (0572): the inventory of devices tagged server, clusters with
// their checks, declared and observed dependencies, and a rolling run that
// creates one deployment whose rings are the members in dependency order.
func TestServersClustersDependenciesAndRollingRuns(t *testing.T) {
	pf := newPatchFixture(t)
	f := pf.fixture
	ctx := t.Context()
	tenant := f.tenantA.ID
	db, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant, MachineID: "SRV-DB", Hostname: "db-1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	laptop, _ := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant, MachineID: "LAP-1", Hostname: "lap-1", OS: "windows"})
	tag := func(id uuid.UUID) {
		if err := f.env.DB.InTenant(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
			return store.SetRemoteTagTx(ctx, tx, tenant, id, "server", nil, time.Now())
		}); err != nil {
			t.Fatal(err)
		}
	}
	tag(pf.device)
	tag(db.ID)
	pf.exec(t, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
		groups, site, last_seen, agent_version, enrolled_at, secret_hash, hardware)
		values ($1,$2,$3,'db-1','windows','Windows Server 2022',20348,'x64','[]','','now','1.0','now','s2',
		'{"ip_addresses":["10.0.0.20"]}')`, store.NewID(), tenant, db.ID.String())

	base := "/api/v1/servers/clusters"
	for _, bad := range []map[string]any{
		{"name": "web", "members": []string{pf.device.String(), laptop.ID.String()}},
		{"name": "web", "members": []string{pf.device.String(), db.ID.String()}, "min_healthy": 2},
		{"name": "web", "members": []string{pf.device.String()}, "health_checks": []map[string]any{{"type": "http_ok", "name": "http://example.com/"}}},
		{"name": ""},
	} {
		if rec := f.sendJSON(t, http.MethodPost, base, "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d %s", bad, rec.Code, rec.Body)
		}
	}
	if rec := f.sendJSON(t, http.MethodPost, base, "token-a-analyst", map[string]any{"name": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	rec := f.sendJSON(t, http.MethodPost, base, "token-a", map[string]any{
		"name": "erp", "min_healthy": 1, "members": []string{pf.device.String(), db.ID.String()},
		"health_checks": []map[string]any{{"type": "db_connect", "name": "postgres://db-1:5432"}, {"type": "process_running", "name": "erp.exe"}},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create cluster = %d %s", rec.Code, rec.Body)
	}
	cluster := decode(t, rec.Body)
	clusterID := cluster["id"].(string)

	// Observed: the app server (pf.device) connects to db-1's listener.
	now := time.Now().UTC()
	if _, err := f.env.DB.RecordHostReport(ctx, tenant, db.ID, protocol.HostReport{NetworkKnown: true,
		Listeners: []protocol.Listener{{Port: 5432}}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.RecordHostReport(ctx, tenant, pf.device, protocol.HostReport{NetworkKnown: true,
		Connections: []protocol.Connection{{RemoteIP: "10.0.0.20", RemotePort: 5432}, {RemoteIP: "10.0.0.99", RemotePort: 443}}}, now); err != nil {
		t.Fatal(err)
	}
	rec = f.sendJSON(t, http.MethodGet, "/api/v1/servers/dependencies", "token-a", nil)
	if body := rec.Body.String(); !strings.Contains(body, `"source":"observed"`) || !strings.Contains(body, `"to_hostname":"db-1"`) || strings.Contains(body, "10.0.0.99") {
		t.Fatalf("observed dependencies = %s", body)
	}
	// Declared, and refused twice.
	dep := map[string]any{"from_device": pf.device.String(), "to_device": db.ID.String(), "port": 5432, "service": "erp database"}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/servers/dependencies", "token-a", dep); rec.Code != http.StatusCreated {
		t.Fatalf("declare = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/servers/dependencies", "token-a", dep); rec.Code != http.StatusConflict {
		t.Fatalf("declare twice = %d", rec.Code)
	}

	rec = f.sendJSON(t, http.MethodGet, "/api/v1/servers", "token-a", nil)
	if body := rec.Body.String(); !strings.Contains(body, `"hostname":"db-1"`) || !strings.Contains(body, `"clusters":["erp"]`) ||
		!strings.Contains(body, `"listening":[5432]`) || strings.Contains(body, "lap-1") {
		t.Fatalf("servers = %s", body)
	}

	// The fixture's own deployment covers the app server: finish it first.
	pf.exec(t, `update patch_deployments set state = 'completed' where deployment_id = $1`, pf.depID)
	// A rolling run: one deployment, gate ring first, then db-1 (depended
	// on) before the app server.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/servers/rolling-runs", "token-a",
		map[string]any{"cluster_id": clusterID, "package_id": pf.pkgID}); rec.Code != http.StatusBadRequest {
		t.Fatalf("no reason = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/servers/rolling-runs", "token-a",
		map[string]any{"cluster_id": clusterID, "package_id": pf.pkgID, "reason": "December patching"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("start run = %d %s", rec.Code, rec.Body)
	}
	run := decode(t, rec.Body)
	steps := run["steps"].([]any)
	if len(steps) != 2 || steps[0].(map[string]any)["hostname"] != "db-1" || run["state"] != "pending_approval" {
		t.Fatalf("run = %v", run)
	}
	var rings, state string
	_ = f.env.DB.InTenant(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select rings::text, state from patch_deployments where deployment_id = $1`, run["deployment_id"]).Scan(&rings, &state)
	})
	if !strings.Contains(rings, "Drain gate") || !strings.Contains(rings, "endpoint:"+db.ID.String()) || state != "pending_approval" {
		t.Fatalf("deployment rings = %s state = %s", rings, state)
	}
	// Nothing moves before approval.
	if svc := f.server.RollingRuns(); svc == nil {
		t.Fatal("no orchestrator with a patch service")
	} else if moved, err := svc.Step(ctx, tenant, uuid.MustParse(run["id"].(string))); err != nil || moved {
		t.Fatalf("stepped before approval: %v %v", moved, err)
	}
	runPath := "/api/v1/servers/rolling-runs/" + run["id"].(string)
	if rec := f.sendJSON(t, http.MethodPost, runPath+"/cancel", "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("cancel without reason = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPost, runPath+"/cancel", "token-a", map[string]any{"reason": "change freeze"})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["state"] != "cancelled" {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body)
	}
	for _, a := range []string{"server_cluster.create", "server_dependency.add", "rolling_run.start", "rolling_run.cancel"} {
		if len(f.auditActions(t, tenant, a)) != 1 {
			t.Errorf("%s not audited", a)
		}
	}
	// Tenant B sees none of it.
	if rec := f.sendJSON(t, http.MethodGet, "/api/v1/servers/clusters", "token-b", nil); strings.Contains(rec.Body.String(), "erp") {
		t.Fatalf("tenant B saw a cluster: %s", rec.Body)
	}
}
