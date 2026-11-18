package api

import (
	"context"
	"errors"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Entitlement sources for the commercial core, selected by deployment shape --
// the twin of pricesource.go's priceSource. Where the price seam answers "what
// does this feature cost", this seam answers "which features may this tenant
// use", and it is selected the same way: the signed licence grant on-prem, the
// DB tenant_entitlements table in SaaS.
//
// Two sources, matching the price seam's design:
//   - SaaS: the live tenant_entitlements a superadmin grants (s.db.TenantEntitlement(s)).
//   - On-prem: the signed dslic2 licence grant, never a live table. On a fresh
//     on-prem install tenant_entitlements is EMPTY, so reading it directly would
//     read every paid feature as unpaid; the grant is the authority there.
//
// The whole point is that the two editions resolve BOTH entitlements and prices
// from one authority and cannot drift: four sites used to read
// db.TenantEntitlement(s) directly (usage metering, the account/nav view and
// the signed-bundle feature compilation), none consulting the grant on-prem.
// entitlementView / entitledProducts close that drift.
//
// This lives in the api package, not billing, for the same reason the price
// seam does: billing/resolution.go and billing/products.go stay pure and import
// neither the store nor the license package. The store->billing mapping and the
// grant->billing mapping both happen here.

// entitlementView resolves one product's entitlement for a tenant into the pure
// billing.EntitlementView the resolver takes. On-prem (s.licenceGoverned) the
// allowed set is the grant's paid features for that product; the product's free
// defaults still resolve through billing regardless, so they are not listed
// here (EffectiveFeatures/PaidFeatures add them). In SaaS it reads
// s.db.TenantEntitlement, treating pgx.ErrNoRows as an empty allowed set (the
// tenant bought nothing beyond defaults) rather than an error.
//
// It is deliberately total so a caller can use it without error handling: a SaaS
// read error degrades to an empty (defaults-only) view and logs, the same soft
// direction the callers took when they read the store themselves.
func (s *Server) entitlementView(ctx context.Context, tenantID uuid.UUID, product billing.Product) billing.EntitlementView {
	if s.licenceGoverned {
		if grant, ok := s.grantFor(product); ok {
			return billing.NewEntitlementView(product, grant.AllowedFeatures())
		}
		// The licence carries no grant for this product (e.g. patcher under a
		// dslic1-derived grant): defaults only, no paid feature.
		return billing.NewEntitlementView(product, nil)
	}
	ent, err := s.db.TenantEntitlement(ctx, tenantID, string(product))
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("could not load entitlement; treating as defaults-only",
				"tenant", tenantID, "product", product, "err", err)
		}
		return billing.NewEntitlementView(product, nil)
	}
	return billing.NewEntitlementView(product, ent.AllowedFeatures)
}

// entitledProducts resolves a view per product the tenant holds, for the
// all-products callers (metering and the account/nav view). On-prem it returns a
// view for every product the grant covers -- dlp always, patcher when a grant
// for it is present -- so a licensed deployment meters and shows exactly what
// the signed licence entitles, never the empty DB. In SaaS it maps every
// tenant_entitlements row through billing.NewEntitlementView, which is the set
// of products the tenant has purchased.
//
// Soft-fail in SaaS: a per-tenant read error logs and yields no views rather
// than failing the whole page, the same behaviour the callers had inline.
func (s *Server) entitledProducts(ctx context.Context, tenantID uuid.UUID) []billing.EntitlementView {
	if s.licenceGoverned {
		out := []billing.EntitlementView{}
		for _, product := range []billing.Product{billing.ProductDLP, billing.ProductPatcher} {
			if _, ok := s.grantFor(product); !ok {
				continue
			}
			out = append(out, s.entitlementView(ctx, tenantID, product))
		}
		return out
	}
	ents, err := s.db.TenantEntitlements(ctx, tenantID)
	if err != nil {
		s.log.Warn("could not load entitlements; reporting none",
			"tenant", tenantID, "err", err)
		return []billing.EntitlementView{}
	}
	out := make([]billing.EntitlementView, 0, len(ents))
	for _, ent := range ents {
		out = append(out, billing.NewEntitlementView(billing.Product(ent.Product), ent.AllowedFeatures))
	}
	return out
}

// grantFor is the on-prem grant lookup for a product, and the one place the two
// sources of a grant on the Server are reconciled. The DLP grant is carried on
// the Server directly (s.licenceGrant, set from Options exactly as the price
// seam reads it in pricesource.go), so it is returned without a licensing
// service -- the on-prem fixtures set only o.LicenceGrant. Any other product
// (patcher) is not carried on Options, so it is looked up through the licensing
// service's GrantFor when one is configured; a nil service reports it absent,
// matching the dslic1-derived grant that carries only DLP. ok is false when the
// licence carries no grant for the product, so the caller resolves it to
// defaults only.
func (s *Server) grantFor(product billing.Product) (license.Grant, bool) {
	if product == billing.Product(license.ProductDLP) {
		return s.licenceGrant, true
	}
	if s.licensing != nil {
		return s.licensing.GrantFor(string(product))
	}
	return license.Grant{}, false
}

// trialActive reports whether the workspace is on a trial that has not ended.
// SaaS only: a licence-governed or single-tenant deployment is licensed, not
// trialled, and its tenant row carries the default plan rather than anything
// that means a trial. Fails closed on a store error, because this only ever
// adds features.
func (s *Server) trialActive(ctx context.Context, tenantID uuid.UUID) bool {
	if s.licenceGoverned || s.singleTenant {
		return false
	}
	facts, err := s.accountFacts(ctx, tenantID)
	if err != nil {
		return false
	}
	return billing.TrialActive(facts.Plan, facts.TrialEndsAt, time.Now())
}

// visibleProducts is entitledProducts with the trial overlay on: for a
// workspace on a live trial, every product holds every paid feature. It is what
// the console's menu and the Patcher routes read, so a trial can use all of DLP
// and Patcher.
//
// It is deliberately not what usage metering or invoicing read: those stay on
// entitledProducts, the stored entitlement, so nothing a trial can see is ever
// priced or billed.
func (s *Server) visibleProducts(ctx context.Context, tenantID uuid.UUID) []billing.EntitlementView {
	views := s.entitledProducts(ctx, tenantID)
	if !s.trialActive(ctx, tenantID) {
		return views
	}
	for _, product := range []billing.Product{billing.ProductDLP, billing.ProductPatcher} {
		held := -1
		var existing []string
		for i, v := range views {
			if v.Product == product {
				held = i
				for f, on := range v.Allowed {
					if on {
						existing = append(existing, string(f))
					}
				}
			}
		}
		view := billing.NewEntitlementView(product, billing.TrialAllowed(product, existing))
		if held >= 0 {
			views[held] = view
		} else {
			views = append(views, view)
		}
	}
	return views
}
