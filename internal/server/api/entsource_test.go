package api

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// These are white-box tests (package api) because entitlementView and
// entitledProducts are the unexported entitlement seam -- the twin of
// pricesource.go's priceSource. They assert the seam resolves from the right
// authority per edition: the DB tenant_entitlements in SaaS, the signed licence
// grant on-prem where that table is empty.

// onPremGrant is the fixture grant an on-prem (licence-governed) deployment
// reads entitlement from: the five features ToDLPGrant carries.
func onPremGrant() license.Grant {
	return license.Grant{
		Product:      license.ProductDLP,
		PaidFeatures: []string{"ai_prompt", "edm", "siem", "ticketing", "sso"},
		Seats:        10,
		NotBefore:    time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(24 * time.Hour),
	}
}

func newServer(t *testing.T, db *store.DB, customize func(*Options)) *Server {
	t.Helper()
	opts := Options{Log: slog.New(slog.DiscardHandler)}
	if customize != nil {
		customize(&opts)
	}
	return New(db, opts)
}

// TestEntitlementViewSaaSReadsDB: in SaaS (no licence) the view is the tenant's
// tenant_entitlements row, mapped into the pure billing view.
func TestEntitlementViewSaaSReadsDB(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-bank")

	if err := env.DB.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"siem"},
	}); err != nil {
		t.Fatalf("set entitlement: %v", err)
	}

	s := newServer(t, env.DB, nil)
	view := s.entitlementView(ctx, tenant.ID, billing.ProductDLP)
	if !view.Allowed[billing.FeatureSIEM] {
		t.Error("SaaS view should allow the DB-granted siem feature")
	}
	if view.Allowed[billing.FeatureEDM] {
		t.Error("SaaS view allowed edm, which was not granted in the DB")
	}
}

// TestEntitlementViewSaaSUnknownTenantIsDefaultsOnly: a tenant with no
// entitlement row (pgx.ErrNoRows) is a real "defaults-only" answer, not an
// error or a panic -- no paid feature is allowed.
func TestEntitlementViewSaaSUnknownTenantIsDefaultsOnly(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "beta-nbfc")

	s := newServer(t, env.DB, nil)
	view := s.entitlementView(ctx, tenant.ID, billing.ProductDLP)
	for _, f := range billing.PaidFeatures(billing.ProductDLP) {
		if view.Allowed[f] {
			t.Errorf("a tenant with no entitlement row allowed paid feature %q", f)
		}
	}
}

// TestEntitlementViewOnPremReadsGrant: on-prem (LicenceGoverned, a grant, and
// an EMPTY tenant_entitlements table) the view's Allowed set is the grant's
// paid features -- the empty DB is never read as "no paid feature".
func TestEntitlementViewOnPremReadsGrant(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "on-prem-bank")

	s := newServer(t, env.DB, func(o *Options) {
		o.LicenceGoverned = true
		o.LicenceGrant = onPremGrant()
	})
	// tenant_entitlements is deliberately left empty for this tenant.
	view := s.entitlementView(ctx, tenant.ID, billing.ProductDLP)
	for _, f := range []billing.Feature{
		billing.FeatureAIPrompt, billing.FeatureEDM, billing.FeatureSIEM,
		billing.FeatureTicketing, billing.FeatureSSO,
	} {
		if !view.Allowed[f] {
			t.Errorf("on-prem view missing grant-entitled paid feature %q", f)
		}
	}
}

// TestEntitledProductsOnPremCoversGrantedProducts: on-prem the all-products
// resolver returns a view for every product the grant covers -- dlp (always,
// from the Server's LicenceGrant) -- and never reads the empty DB.
func TestEntitledProductsOnPremCoversGrantedProducts(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "on-prem-dlp")

	s := newServer(t, env.DB, func(o *Options) {
		o.LicenceGoverned = true
		o.LicenceGrant = onPremGrant()
	})
	views := s.entitledProducts(ctx, tenant.ID)
	var dlp *billing.EntitlementView
	for i := range views {
		if views[i].Product == billing.ProductDLP {
			dlp = &views[i]
		}
	}
	if dlp == nil {
		t.Fatal("on-prem entitledProducts returned no dlp view")
	}
	if !dlp.Allowed[billing.FeatureSIEM] {
		t.Error("on-prem dlp view missing the grant's siem feature")
	}
}

// TestEntitledProductsSaaSMapsRows: in SaaS the all-products resolver maps each
// tenant_entitlements row into a view.
func TestEntitledProductsSaaSMapsRows(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "saas-bank")

	if err := env.DB.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"edm"},
	}); err != nil {
		t.Fatalf("set entitlement: %v", err)
	}

	s := newServer(t, env.DB, nil)
	views := s.entitledProducts(ctx, tenant.ID)
	if len(views) != 1 || views[0].Product != billing.ProductDLP {
		t.Fatalf("views = %+v, want one dlp view", views)
	}
	if !views[0].Allowed[billing.FeatureEDM] {
		t.Error("SaaS dlp view missing the DB-granted edm feature")
	}
}

// A workspace on a live trial sees every product with every paid feature, so it
// can find out whether Patcher and the paid DLP features are worth buying. The
// overlay is for what the console shows and the Patcher routes allow; the
// stored entitlement, which usage and invoicing read, is left alone.
func TestATrialSeesAllOfDLPAndPatcherWithoutAnythingStored(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "trial-sees-all")
	if err := env.DB.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"siem"},
	}); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, env.DB, nil)

	hold := func(views []billing.EntitlementView, p billing.Product) *billing.EntitlementView {
		for i := range views {
			if views[i].Product == p {
				return &views[i]
			}
		}
		return nil
	}
	setPlan := func(plan string, ends *time.Time) {
		t.Helper()
		if err := env.DB.SetTenantPlan(ctx, tenant.ID, plan, ends); err != nil {
			t.Fatal(err)
		}
		s = newServer(t, env.DB, nil) // a fresh account cache
	}
	future, past := time.Now().Add(72*time.Hour), time.Now().Add(-time.Hour)

	setPlan("trial", &future)
	views := s.visibleProducts(ctx, tenant.ID)
	pv := hold(views, billing.ProductPatcher)
	if pv == nil {
		t.Fatal("a live trial does not see Patcher")
	}
	for _, f := range billing.PaidFeatures(billing.ProductPatcher) {
		if !pv.Allowed[f] {
			t.Errorf("trial Patcher is missing paid feature %q", f)
		}
	}
	dv := hold(views, billing.ProductDLP)
	if dv == nil || !dv.Allowed[billing.FeatureSIEM] || !dv.Allowed[billing.FeatureDiscovery] {
		t.Errorf("trial DLP = %+v, want what it holds plus every paid feature", dv)
	}

	// Nothing was stored, and the metering and invoicing read is unchanged.
	if hold(s.entitledProducts(ctx, tenant.ID), billing.ProductPatcher) != nil {
		t.Error("the trial overlay leaked into entitledProducts, which usage and invoicing read")
	}
	if _, err := env.DB.TenantEntitlement(ctx, tenant.ID, "patcher"); err == nil {
		t.Error("the trial overlay stored a Patcher entitlement")
	}

	// Ended trial, and a paid plan: Patcher goes, nothing to revoke.
	setPlan("trial", &past)
	if hold(s.visibleProducts(ctx, tenant.ID), billing.ProductPatcher) != nil {
		t.Error("an ended trial still sees Patcher")
	}
	setPlan("team", nil)
	if hold(s.visibleProducts(ctx, tenant.ID), billing.ProductPatcher) != nil {
		t.Error("a paid Team plan sees Patcher without having bought it")
	}
	// A trial with no recorded end is not a live trial.
	setPlan("trial", nil)
	if hold(s.visibleProducts(ctx, tenant.ID), billing.ProductPatcher) != nil {
		t.Error("a trial with no end date sees Patcher")
	}
}
