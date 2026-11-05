package billing_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// TestTenantAllowsDeniesPaidWithoutEntitlement pins the tenancy audit from
// FEAT-002. TenantAllows reads tenant_entitlements directly (it has no licence
// grant), so:
//
//   - a product DEFAULT is always allowed, with or without a row;
//   - a PAID feature is allowed only when the tenant's entitlement row lists
//     it, and an empty/absent row (which is exactly the on-prem state) denies
//     it.
//
// The on-prem denial is correct ONLY because main.go never wires TenantAllows
// under -tenancy single (see the doc comment on billing.TenantAllows): its two
// callers, the SIEM forwarder plan check and the ticketing sweep, are gated off
// on-prem, so the empty table is never read as "unpaid" for a real decision.
// This test holds that SaaS contract so a future change cannot silently let an
// empty DB deny a paid feature on a deployment that does reach here.
func TestTenantAllowsDeniesPaidWithoutEntitlement(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "tenant-allows")

	// No entitlement row: a default is on, a paid feature is off.
	if !billing.TenantAllows(ctx, env.DB, tenant.ID, billing.FeatureDLPCore) {
		t.Error("a DLP default must be allowed even with no entitlement row")
	}
	if billing.TenantAllows(ctx, env.DB, tenant.ID, billing.FeatureSIEM) {
		t.Error("a paid feature must be denied when the tenant has no entitlement row")
	}

	// Grant siem: now it is allowed, edm still is not.
	if err := env.DB.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"siem"},
	}); err != nil {
		t.Fatalf("set entitlement: %v", err)
	}
	if !billing.TenantAllows(ctx, env.DB, tenant.ID, billing.FeatureSIEM) {
		t.Error("siem must be allowed once the entitlement row lists it")
	}
	if billing.TenantAllows(ctx, env.DB, tenant.ID, billing.FeatureEDM) {
		t.Error("edm must stay denied; only siem was granted")
	}
}
