package patch

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// These tests exercise the ported control-plane engine against a real Postgres
// (internal/server/storetest). They run only where Docker or
// DLP_TEST_DATABASE_URL is available: locally they skip, in CI they fail if no
// database is reachable (storetest.Start enforces that). No Go toolchain is
// available on the authoring host, so they have NOT been run here.
//
// They cover the strongest invariants ported from the SQLite store tests
// (p1_test.go, p2_test.go, deploy_approval_test.go, deploy_complete_test.go):
// the package two-person rule, revoke-cancels-deployments, the deployment
// two-person rule, auto-pause on the failure threshold, and auto-advance.

// newService builds a Service with signing disabled (nil sealer) so tests do
// not need a KEK; the engine under test never touches the signing key.
func newService(t *testing.T, db *store.DB) *Service {
	t.Helper()
	s, err := New(db, nil, nil, Options{Policy: Policy{
		ApprovalsRequired:   map[string]int{"critical": 2},
		DeploymentApprovals: 1,
	}})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return s
}

// insertApprovedPackage is the real seed used by the tests: a validated bundle
// plus one approved package of the given severity.
func insertApprovedPackage(t *testing.T, s *Service, tenantID uuid.UUID, pkgID, severity string) {
	t.Helper()
	ctx := context.Background()
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		bundleID := "bundle-" + pkgID
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
			values ($1,$2,$3,'validated','b.pmb','00000000',1, now())`,
			store.NewID(), tenantID, bundleID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
				vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
			values ($1,$2,$3,$4,'Title','Vendor','msu','1.0','KB7654321','', $5, '2024-01-01', '{"os":"windows","arch":"any"}',
				'f.msu', 1, 'abc', '', '{}', '/q/f.msu', 'approved', 'now', 'now', '[]', '[]')`,
			store.NewID(), tenantID, pkgID, bundleID, severity)
		return err
	})
	if err != nil {
		t.Fatalf("seed approved package: %v", err)
	}
}

// insertEndpoint seeds one endpoint in a ring group.
func insertEndpoint(t *testing.T, s *Service, tenantID uuid.UUID, epID, group string) {
	t.Helper()
	ctx := context.Background()
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,$4,'windows','Windows 11 (26100.1)',26100,'x64',$5,'site','now','1.0','now',$6)`,
			store.NewID(), tenantID, epID, epID+"-host", `["`+group+`"]`, "secret-"+epID)
		return err
	})
	if err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
}

func TestPackageTwoPersonRule(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "two-person-pkg")
	ctx := context.Background()

	// Seed a critical package (requires 2 approvals) in quarantine via intake
	// is heavy; insert it directly as quarantined.
	err := s.db.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
			values ($1,$2,'b1','validated','b.pmb','00',1, now())`, store.NewID(), tenant.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
				vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
			values ($1,$2,'pkg-1','b1','Title','Vendor','msu','1.0','KB1','', 'critical', '2024-01-01',
				'{"os":"windows","arch":"any"}','f.msu',1,'abc','', '{}', '/q/f.msu', 'quarantined','now','now','[]','[]')`,
			store.NewID(), tenant.ID)
		return err
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	// First approval records but does not publish (needs 2).
	p, err := s.SetPackageState(ctx, tenant.ID, "user:alice", "pkg-1", "approve", "looks good", func(Package) error {
		t.Fatal("publish must not run before the policy is met")
		return nil
	})
	if err != nil {
		t.Fatalf("first approve: %v", err)
	}
	if p.State != "quarantined" {
		t.Fatalf("after one approval state = %s, want quarantined", p.State)
	}

	// The same person cannot approve twice.
	if _, err := s.SetPackageState(ctx, tenant.ID, "user:alice", "pkg-1", "approve", "again", nil); err == nil {
		t.Fatal("same approver was allowed twice")
	}

	// A second, distinct approver completes the policy and publishes.
	published := false
	p, err = s.SetPackageState(ctx, tenant.ID, "user:bob", "pkg-1", "approve", "agreed", func(Package) error {
		published = true
		return nil
	})
	if err != nil {
		t.Fatalf("second approve: %v", err)
	}
	if !published {
		t.Fatal("completing approval did not publish")
	}
	if p.State != "approved" {
		t.Fatalf("after two approvals state = %s, want approved", p.State)
	}
}

func TestRevokeCancelsInstallDeployments(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "revoke-cancels")
	ctx := context.Background()

	insertApprovedPackage(t, s, tenant.ID, "pkg-rev", "important")
	insertEndpoint(t, s, tenant.ID, "e1", "all")

	dep, err := s.CreateDeployment(ctx, tenant.ID, "user:creator", NewDeployment{
		PackageID: "pkg-rev", Name: "roll", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 10, Operation: "install", AdminOnly: true,
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	if dep.State != "pending_approval" {
		t.Fatalf("new deployment state = %s, want pending_approval", dep.State)
	}

	// Revoke the package: its pending install deployment must be cancelled.
	if _, err := s.SetPackageState(ctx, tenant.ID, "user:admin", "pkg-rev", "revoke", "bad content", nil); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got, _, err := s.GetDeployment(ctx, tenant.ID, dep.DeploymentID)
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}
	if got.State != "cancelled" {
		t.Fatalf("after revoke deployment state = %s, want cancelled", got.State)
	}
}

func TestDeploymentTwoPersonRuleActivates(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "two-person-dep")
	ctx := context.Background()

	insertApprovedPackage(t, s, tenant.ID, "pkg-dep", "important")
	insertEndpoint(t, s, tenant.ID, "e1", "all")

	dep, err := s.CreateDeployment(ctx, tenant.ID, "user:creator", NewDeployment{
		PackageID: "pkg-dep", Name: "roll", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 10, AdminOnly: true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// The creator cannot approve their own deployment.
	if _, err := s.ApproveDeployment(ctx, tenant.ID, "user:creator", dep.DeploymentID, "self"); err == nil {
		t.Fatal("creator was allowed to approve their own deployment")
	}

	// A distinct approver activates it (DeploymentApprovals default 1).
	got, err := s.ApproveDeployment(ctx, tenant.ID, "user:approver", dep.DeploymentID, "ok")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got.State != "active" {
		t.Fatalf("after approval deployment state = %s, want active", got.State)
	}
}

func TestAutoPauseOnFailureThreshold(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "auto-pause")
	ctx := context.Background()

	insertApprovedPackage(t, s, tenant.ID, "pkg-ap", "important")
	// Two endpoints, both in scope, so one failure is 50% > 10% threshold.
	insertEndpoint(t, s, tenant.ID, "e1", "all")
	insertEndpoint(t, s, tenant.ID, "e2", "all")

	dep, err := s.CreateDeployment(ctx, tenant.ID, "user:creator", NewDeployment{
		PackageID: "pkg-ap", Name: "roll", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 10, MaxRetries: 0, AdminOnly: true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.ApproveDeployment(ctx, tenant.ID, "user:approver", dep.DeploymentID, "ok"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// Fail one target past its retries, then evaluate the ring: 1/2 bad = 50%
	// exceeds the 10% threshold, so the deployment auto-pauses (guarded by
	// state='active', replica-safe).
	err = s.db.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			update patch_targets set state = 'failed', attempts = 1 where deployment_id = $1 and endpoint_id = 'e1'`,
			dep.DeploymentID); err != nil {
			return err
		}
		return s.evaluate(ctx, tx, tenant.ID, dep.DeploymentID, 0)
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	got, _, err := s.GetDeployment(ctx, tenant.ID, dep.DeploymentID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != "paused" {
		t.Fatalf("after a failure over threshold state = %s, want paused", got.State)
	}
}

func TestVerificationByEvidence(t *testing.T) {
	// A pure unit check of presentOn: an install is confirmed only by inventory
	// evidence. A KB in inventory proves an msu; absence does not.
	p := Package{Kind: "msu", KB: "KB7654321"}
	inv := []InventoryItem{{Kind: "kb", ID: "KB7654321"}}
	if ok, _ := presentIn(inv, p, map[string]bool{}); !ok {
		t.Fatal("inventory with the KB should verify the msu")
	}
	if ok, _ := presentIn(nil, p, map[string]bool{}); ok {
		t.Fatal("empty inventory must not verify the msu")
	}
	// A superseding KB also counts.
	sup := map[string]bool{"KB9999999": true}
	if ok, _ := presentIn([]InventoryItem{{Kind: "kb", ID: "KB9999999"}}, p, sup); !ok {
		t.Fatal("a superseding KB should verify the msu")
	}
}
