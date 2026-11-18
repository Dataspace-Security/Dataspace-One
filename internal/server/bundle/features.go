package bundle

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Feature resolution for the signed bundle.
//
// The per-device effective feature set rides inside the signed policy bundle
// (model.go Bundle.Features) rather than a second distribution channel. This
// file does the store reads and maps them into the plain data the pure
// billing resolver takes -- entitlement views, assignment rows, a kill set --
// and converts the two map[billing.Feature]bool results back into the
// string-keyed Bundle.Features shape. billing/resolution.go stays free of any
// store or license import; the store->billing.KillSet adapter lives here, in
// the bundle package, so it never pulls the api layer into bundle.
//
// Group-level, by design (see FEAT-001/plan.md): bundles are compiled and
// signed PER GROUP and served to every device in that group, so the embedded
// set is the GROUP's effective set -- entitlement INTERSECT the group's
// assignments, minus kill switches, defaults always on. deviceID is passed
// empty so only group- and tenant-scope assignments resolve; a device-scope
// override would force one signed bundle per device and is a recorded
// limitation deferred beyond Phase 6.

// featuresFor resolves the effective feature set for the group this bundle is
// being compiled for, for every billed product, and returns it in the
// Bundle.Features shape (product string -> feature string -> on). groupID is
// nil for a tenant-wide bundle, in which case only tenant/default scope
// resolves (no group assignments match an empty group id).
func (s *Service) featuresFor(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (map[string]map[string]bool, error) {
	kills, err := s.killSetFor(ctx)
	if err != nil {
		return nil, err
	}

	groupScope := ""
	if groupID != nil {
		groupScope = groupID.String()
	}

	// A workspace on a live trial resolves every paid feature on, for every
	// product, so the agents it enrols behave as the console tells the
	// administrator they will. SaaS only: on-prem the signed grant is the
	// authority and a trial is not a thing.
	trial := false
	if s.licenceGrants == nil {
		if acct, err := s.db.TenantAccount(ctx, tenantID); err == nil {
			trial = billing.TrialActive(acct.Plan, acct.TrialEndsAt, s.now())
		}
	}

	out := map[string]map[string]bool{}
	for _, product := range []billing.Product{billing.ProductDLP, billing.ProductPatcher} {
		productKey := string(product)

		// The tenant's entitlement for this product. On-prem (a licence grant is
		// configured) the authority is the signed grant, not the empty
		// tenant_entitlements table -- the twin of the api layer's entsource.go.
		// In SaaS it is the DB row; no row means the tenant has bought nothing
		// beyond the product's defaults -- a real answer, not a failure, so an
		// empty view (defaults still resolve on).
		var allowed []string
		if s.licenceGrants != nil {
			// A product absent from the grant map resolves to defaults only
			// (nil allowed set), matching entsource.go's on-prem behaviour.
			allowed = s.licenceGrants[productKey]
		} else {
			ent, err := s.db.TenantEntitlement(ctx, tenantID, productKey)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, fmt.Errorf("bundle: tenant entitlement %s: %w", productKey, err)
			}
			if err == nil {
				allowed = ent.AllowedFeatures
			}
		}
		if trial {
			allowed = billing.TrialAllowed(product, allowed)
		}
		view := billing.NewEntitlementView(product, allowed)

		assignments, err := s.featureAssignmentsFor(ctx, tenantID, productKey)
		if err != nil {
			return nil, err
		}

		// deviceID empty: group-level resolution only (see file-level note).
		effective := billing.EffectiveFeatures(view, assignments, kills, "", groupScope)

		fs := make(map[string]bool, len(effective))
		for f, on := range effective {
			fs[string(f)] = on
		}
		out[productKey] = fs
	}
	return out, nil
}

// featureAssignmentsFor reads a tenant's feature assignments for a product and
// maps each store row into the billing.Assignment shape the resolver takes.
func (s *Service) featureAssignmentsFor(ctx context.Context, tenantID uuid.UUID, product string) ([]billing.Assignment, error) {
	rows, err := s.db.ListFeatureAssignments(ctx, tenantID, product)
	if err != nil {
		return nil, fmt.Errorf("bundle: list feature assignments %s: %w", product, err)
	}
	out := make([]billing.Assignment, 0, len(rows))
	for _, a := range rows {
		out = append(out, billing.Assignment{
			Scope:    a.Scope,
			TargetID: a.TargetID,
			Feature:  billing.Feature(a.Feature),
			Enabled:  a.Enabled,
		})
	}
	return out, nil
}

// killSetFor is the store->billing.KillSet adapter for the bundle path: it
// reads the deployment-wide kill switches and folds them into the plain
// billing.KillSet the resolver takes. It lives in the bundle package so the
// adapter does not pull the api layer into bundle (the api layer has its own
// identical adapter, platform.go killSetFor, for the request path). Unlike the
// api version this returns the error rather than failing open: a bundle is
// signed once and held by the fleet until the next publish, so compiling one
// on an unknown kill state must fail the publish rather than silently ship a
// bundle that ignores a kill switch.
func (s *Service) killSetFor(ctx context.Context) (billing.KillSet, error) {
	rows, err := s.db.ListKillSwitches(ctx)
	if err != nil {
		return billing.KillSet{}, fmt.Errorf("bundle: list kill switches: %w", err)
	}
	pairs := map[billing.Product][]billing.Feature{}
	for _, k := range rows {
		pairs[billing.Product(k.Product)] = append(pairs[billing.Product(k.Product)], billing.Feature(k.Feature))
	}
	return billing.NewKillSet(pairs), nil
}
