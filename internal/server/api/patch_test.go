package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/api"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// These tests need Postgres (storetest) like the rest of this package. They
// have NOT been run on the authoring host, which has no Go toolchain.

// patchFixture is the default fixture plus a patch control plane and, in
// tenant A, one approved package with an active deployment whose only target
// (tenant A's enrolled device) has staged the package.
type patchFixture struct {
	*fixture
	depID  string
	pkgID  string
	device uuid.UUID
}

func newPatchFixture(t *testing.T) *patchFixture {
	t.Helper()
	objects, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	f := newFixtureWithOptions(t, func(o *api.Options) {
		svc, err := patchsvc.New(storetest.Start(t).DB, objects, nil, patchsvc.Options{})
		if err != nil {
			t.Fatalf("patch service: %v", err)
		}
		o.Patch = svc
	})
	pf := &patchFixture{
		fixture: f,
		depID:   "d-" + uuid.NewString()[:12],
		pkgID:   "pkg-" + uuid.NewString()[:8],
		device:  f.firstDevice(t),
	}

	tenant := f.tenantA.ID
	grantPatcher(t, f, tenant)
	err = f.env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx pgx.Tx) error {
		bundle := "bundle-" + pf.pkgID
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
			values ($1,$2,$3,'validated','b.pmb','00000000',1, now())`, store.NewID(), tenant, bundle); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
				vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
			values ($1,$2,$3,$4,'Title','Vendor','msu','1.0','KB1','', 'important', '2024-01-01',
				'{"os":"windows","arch":"any"}','f.msu',1,'abc','', '{}', '/q/f.msu', 'approved','now','now','[]','[]')`,
			store.NewID(), tenant, pf.pkgID, bundle); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,'host','windows','Windows 11 (26100.1)',26100,'x64','["all"]','site','now','1.0','now','s')`,
			store.NewID(), tenant, pf.device.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_deployments (id, tenant_id, deployment_id, package_id, name, state, justification,
				current_ring, max_failure_pct, max_retries, window_start, window_end, created_by, created_at, updated_at,
				rings)
			values ($1,$2,$3,$4,'roll','active','',0,10,3,'','','user:c','now','now','[{"name":"all","groups":["all"]}]')`,
			store.NewID(), tenant, pf.depID, pf.pkgID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, updated_at)
			values ($1,$2,$3,$4,0,'staged','now')`, tenant, pf.depID, pf.device.String(), pf.pkgID)
		return err
	})
	if err != nil {
		t.Fatalf("seed patch data: %v", err)
	}
	return pf
}

// grantPatcher gives a tenant the Patcher product, as the platform entitlement
// grant does in production.
func grantPatcher(t *testing.T, f *fixture, tenant uuid.UUID) {
	t.Helper()
	if err := f.env.DB.SetTenantEntitlement(context.Background(), tenant, store.Entitlement{
		TenantID: tenant, Product: "patcher",
	}); err != nil {
		t.Fatalf("grant patcher: %v", err)
	}
}

func (pf *patchFixture) installPath() string {
	return "/api/v1/patch/deployments/" + pf.depID + "/install"
}

func TestPatchRoutesAnswer503WhenNotConfigured(t *testing.T) {
	f := newFixture(t) // no patch plane
	for _, path := range []string{"/api/v1/patch/packages", "/api/v1/patch/deployments", "/api/v1/patch/needed",
		"/api/v1/patch/deployments/d-x", "/api/v1/patch/keys"} {
		if rec := f.do(t, http.MethodGet, path, "token-a"); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503", path, rec.Code)
		}
	}
	rec := f.postJSON(t, "/api/v1/patch/deployments/d-x/install", "token-a", map[string]any{"scope": map[string]any{"all": true}, "reason": "r"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("install with no patch plane = %d, want 503", rec.Code)
	}
	// The role check comes first: an auditor is told no, not "not configured".
	rec = f.postJSON(t, "/api/v1/patch/deployments/d-x/install", "token-a-auditor", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Errorf("auditor install with no patch plane = %d, want 403", rec.Code)
	}
	// Bundle upload and key registration are owner/admin too, checked first.
	for _, path := range []string{"/api/v1/patch/bundles", "/api/v1/patch/keys"} {
		if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Errorf("analyst POST %s = %d, want 403", path, rec.Code)
		}
		if rec := f.postJSON(t, path, "token-a", map[string]any{}); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("admin POST %s with no patch plane = %d, want 503", path, rec.Code)
		}
	}
}

func TestPatchInstallTriggerIsAdminOnly(t *testing.T) {
	f := newPatchFixture(t)
	body := map[string]any{"scope": map[string]any{"all": true}, "reason": "security fix, install now"}

	if rec := f.postJSON(t, f.installPath(), "", body); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated install = %d, want 401", rec.Code)
	}
	for _, token := range []string{"token-a-auditor", "token-a-analyst"} {
		if rec := f.postJSON(t, f.installPath(), token, body); rec.Code != http.StatusForbidden {
			t.Errorf("install as %s = %d, want 403", token, rec.Code)
		}
	}
	// Nothing was queued by the refusals.
	if n := f.commandCount(t, "install_staged"); n != 0 {
		t.Fatalf("%d install_staged commands queued by refused callers", n)
	}

	// A reason is required.
	if rec := f.postJSON(t, f.installPath(), "token-a", map[string]any{"scope": map[string]any{"all": true}}); rec.Code != http.StatusBadRequest {
		t.Errorf("install without a reason = %d, want 400", rec.Code)
	}

	rec := f.postJSON(t, f.installPath(), "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin install = %d, body %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["requested"] != float64(1) || got["trigger_id"] == "" {
		t.Fatalf("install result = %v, want one requested endpoint", got)
	}
	if n := f.commandCount(t, "install_staged"); n != 1 {
		t.Fatalf("install_staged commands = %d, want 1", n)
	}
}

func TestPatchInstallTriggerOnlyReachesStagedTargets(t *testing.T) {
	f := newPatchFixture(t)
	err := f.env.DB.InTenant(context.Background(), f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update patch_targets set state = 'downloading' where deployment_id = $1`, f.depID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := f.postJSON(t, f.installPath(), "token-a", map[string]any{"scope": map[string]any{"all": true}, "reason": "now"})
	if rec.Code != http.StatusOK {
		t.Fatalf("install = %d, body %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["requested"] != float64(0) {
		t.Fatalf("a downloading target was selected: %v", got)
	}
	if n := f.commandCount(t, "install_staged"); n != 0 {
		t.Fatalf("%d install_staged commands for an unstaged target", n)
	}
}

func TestPatchDeploymentsAreInvisibleAcrossTenants(t *testing.T) {
	f := newPatchFixture(t)
	// Tenant B holds Patcher too, so what is under test is the tenant boundary,
	// not the product one.
	grantPatcher(t, f.fixture, f.tenantB.ID)
	body := map[string]any{"scope": map[string]any{"all": true}, "reason": "r"}

	if rec := f.postJSON(t, f.installPath(), "token-b", body); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B install on tenant A's deployment = %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/patch/deployments/"+f.depID, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reading tenant A's deployment = %d, want 404", rec.Code)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/patch/deployments", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B list = %d", rec.Code)
	}
	if list, _ := decode(t, rec.Body)["deployments"].([]any); len(list) != 0 {
		t.Errorf("tenant B sees %d of tenant A's deployments", len(list))
	}
	if rec := f.postJSON(t, "/api/v1/patch/deployments/"+f.depID+"/cancel", "token-b", map[string]any{"reason": "r"}); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B cancelling tenant A's deployment = %d, want 404", rec.Code)
	}
}

func TestPatchDeploymentDetailShowsTwoPhaseState(t *testing.T) {
	f := newPatchFixture(t)
	// Any authenticated role may read.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/patch/deployments/"+f.depID, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET deployment as %s = %d, body %s", token, rec.Code, rec.Body)
		}
	}
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/patch/deployments/"+f.depID, "token-a").Body)
	targets, _ := got["targets"].([]any)
	if len(targets) != 1 {
		t.Fatalf("targets = %v, want 1", got["targets"])
	}
	tg, _ := targets[0].(map[string]any)
	if tg["state"] != "staged" || tg["overdue"] != false {
		t.Fatalf("target = %v, want staged and not overdue", tg)
	}
	for _, k := range []string{"assigned_at", "staged_at", "deferred_until", "defer_count", "trigger", "bytes_done", "deadline"} {
		if _, ok := tg[k]; !ok {
			t.Errorf("target is missing %q", k)
		}
	}
}

func TestPatchMutationsAreAdminOnly(t *testing.T) {
	f := newPatchFixture(t)
	for _, c := range []struct{ path string }{
		{"/api/v1/patch/packages/" + f.pkgID + "/approve"},
		{"/api/v1/patch/packages/" + f.pkgID + "/revoke"},
		{"/api/v1/patch/deployments/" + f.depID + "/pause"},
		{"/api/v1/patch/deployments/" + f.depID + "/approve"},
		{"/api/v1/patch/deployments/" + f.depID + "/reject"},
	} {
		for _, token := range []string{"token-a-auditor", "token-a-analyst"} {
			if rec := f.postJSON(t, c.path, token, map[string]any{"reason": "r"}); rec.Code != http.StatusForbidden {
				t.Errorf("POST %s as %s = %d, want 403", c.path, token, rec.Code)
			}
		}
	}
	if rec := f.postJSON(t, "/api/v1/patch/deployments", "token-a-analyst", map[string]any{"name": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("create deployment as analyst = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/patch/deployments/"+f.depID+"/frobnicate", "token-a", map[string]any{"reason": "r"}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown deployment action = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/patch/packages/"+f.pkgID+"/frobnicate", "token-a", map[string]any{"reason": "r"}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown package action = %d, want 400", rec.Code)
	}
}

func TestPatchCreateDeploymentEnforcesDeliveryPolicy(t *testing.T) {
	f := newPatchFixture(t)
	n := map[string]any{
		"package_id": f.pkgID, "name": "no deadline",
		// A group no endpoint is in, so it does not overlap the seeded deployment.
		"rings": []map[string]any{{"name": "lab", "groups": []string{"no-such-group"}}},
	}
	// A user-deferrable install with no deadline could be deferred forever.
	if rec := f.postJSON(t, "/api/v1/patch/deployments", "token-a", n); rec.Code != http.StatusBadRequest {
		t.Fatalf("install without a deadline = %d, want 400 (body %s)", rec.Code, rec.Body)
	}
	n["admin_only"] = true
	rec := f.postJSON(t, "/api/v1/patch/deployments", "token-a", n)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin-only install = %d, body %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["state"] != "pending_approval" || got["admin_only"] != true || got["defer_step_minutes"] != float64(240) {
		t.Fatalf("created deployment = %v", got)
	}
}

// The report is real now: the fixture's endpoint has not reported an inventory,
// so the one approved package shows as a gap that cannot be confirmed, and it
// belongs to tenant A alone.
func TestPatchNeededReportsTheGapsOfTheCallersOwnTenant(t *testing.T) {
	f := newPatchFixture(t)
	grantPatcher(t, f.fixture, f.tenantB.ID)

	rec := f.do(t, http.MethodGet, "/api/v1/patch/needed", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("needed = %d", rec.Code)
	}
	got := decode(t, rec.Body)
	list, _ := got["needed"].([]any)
	if len(list) != 1 || got["total_endpoints"] != float64(1) || got["total_needed"] != float64(1) ||
		got["total_approved"] != float64(1) || got["inventory_unreported"] != float64(1) {
		t.Fatalf("needed = %v, want the fixture's one endpoint missing its one approved package", got)
	}
	pkgs, _ := list[0].(map[string]any)["packages"].([]any)
	reason, _ := pkgs[0].(map[string]any)["reason"].(string)
	if !strings.Contains(reason, "no inventory reported") {
		t.Errorf("reason = %q, want it to say the gap cannot be confirmed", reason)
	}

	// Tenant B has no patch data: an empty list, not null and not tenant A's.
	rec = f.do(t, http.MethodGet, "/api/v1/patch/needed", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B needed = %d", rec.Code)
	}
	b := decode(t, rec.Body)
	if list, ok := b["needed"].([]any); !ok || len(list) != 0 || b["total_endpoints"] != float64(0) {
		t.Errorf("tenant B sees %v, want an empty report of its own", b)
	}
}

// commandCount counts tenant A's queued commands of one kind.
func (pf *patchFixture) commandCount(t *testing.T, kind string) int {
	t.Helper()
	var n int
	err := pf.env.DB.InTenant(context.Background(), pf.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from device_commands where kind = $1`, kind).Scan(&n)
	})
	if err != nil {
		t.Fatalf("count commands: %v", err)
	}
	return n
}

// The console hides Patcher from a tenant that does not hold it; the API has to
// refuse too, or a DLP-only tenant's members could call it directly.
func TestPatchRoutesRefuseATenantWithoutThePatcherProduct(t *testing.T) {
	pf := newPatchFixture(t)
	paths := []string{"/api/v1/patch/packages", "/api/v1/patch/deployments", "/api/v1/patch/needed",
		"/api/v1/patch/deployments/" + pf.depID, "/api/v1/patch/keys"}

	// Tenant A holds Patcher; its admin is served.
	for _, path := range paths {
		if rec := pf.do(t, http.MethodGet, path, "token-a"); rec.Code != http.StatusOK {
			t.Errorf("entitled tenant GET %s = %d, want 200", path, rec.Code)
		}
	}
	// Tenant B holds no Patcher entitlement: every route says so, reads and
	// writes alike, and a write changes nothing.
	for _, path := range paths {
		if rec := pf.do(t, http.MethodGet, path, "token-b"); rec.Code != http.StatusForbidden {
			t.Errorf("tenant without Patcher GET %s = %d, want 403", path, rec.Code)
		}
	}
	for _, path := range []string{"/api/v1/patch/keys", "/api/v1/patch/bundles", "/api/v1/patch/deployments"} {
		if rec := pf.postJSON(t, path, "token-b", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Errorf("tenant without Patcher POST %s = %d, want 403", path, rec.Code)
		}
	}
}
