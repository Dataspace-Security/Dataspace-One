package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestPatchRingCountsForCountsInstalledAndFailedPerRing(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "patch-ring-counts")
	conn := adminConn(t)
	suffix := store.NewID().String()[:8]
	bundle, pkg, dep := "b-"+suffix, "pkg-"+suffix, "d-"+suffix
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	exec(`insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
		values ($1,$2,$3,'validated','b.pmb','00',1, now())`, store.NewID(), tenant.ID, bundle)
	exec(`insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
			product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
			vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
		values ($1,$2,$3,$4,'T','V','msu','1','KB1','','important','2024-01-01',
			'{"os":"windows","arch":"any"}','f.msu',1,'abc','','{}','/q/f','approved','now','now','[]','[]')`,
		store.NewID(), tenant.ID, pkg, bundle)
	exec(`insert into patch_deployments (id, tenant_id, deployment_id, package_id, name, state, justification,
			current_ring, max_failure_pct, max_retries, window_start, window_end, created_by, created_at, updated_at, rings)
		values ($1,$2,$3,$4,'roll','active','',0,10,3,'','','user:c','now','now','[{"name":"all","groups":["all"]}]')`,
		store.NewID(), tenant.ID, dep, pkg)
	// Ring 0: installed, verified, failed, pending. Ring 1: pending.
	for i, c := range []struct {
		ring  int
		state string
	}{{0, "installed"}, {0, "verified"}, {0, "failed"}, {0, "pending"}, {1, "pending"}} {
		ep := uuid.NewString()
		exec(`insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,'host','windows','11',1,'x64','["all"]','','now','1','now',$4)`,
			store.NewID(), tenant.ID, ep, "secret-"+ep)
		exec(`insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, updated_at)
			values ($1,$2,$3,$4,$5,$6,'now')`, tenant.ID, dep, ep, pkg, c.ring, c.state)
		_ = i
	}
	got, err := env.DB.PatchRingCountsFor(ctx, tenant.ID, dep)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != (store.PatchRingCounts{Total: 4, Installed: 2, Failed: 1}) {
		t.Errorf("ring 0 = %+v, want 4 total, 2 installed, 1 failed", got[0])
	}
	if got[1] != (store.PatchRingCounts{Total: 1}) {
		t.Errorf("ring 1 = %+v, want 1 pending", got[1])
	}
}
