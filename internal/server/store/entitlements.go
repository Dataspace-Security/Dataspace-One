package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Entitlements: the per-product commercial state the billing resolver reads.
//
// Three tables, all added in phase 4: tenant_entitlements (what a tenant
// bought, per product -- 0070), feature_assignments (which groups or devices
// a tenant switched a feature on for -- 0071), and the deployment-wide
// feature_prices sheet (0069). This file only moves rows; the resolution
// (assigned INTERSECT entitled, device-over-group) and the metering
// arithmetic are pure functions in internal/server/billing. It copies the
// InTenant/InSystem idioms from billing.go.

// IncludedFeatures is the gated DLP features a plan includes: the one shared
// source of the plan-to-features mapping that migration 0072's back-fill CASE
// (applied and immutable, so it cannot call a function) and sign-up's
// entitlement seeding must agree on. It lives in the store, not billing,
// because billing imports the store and not the reverse -- a mapping in
// billing would be unreachable from CompleteSignup -- and
// TestIncludedFeaturesMirrorsMigration0072 pins it to both authorities: the
// 0072 CASE word for word, and billing's plan gate feature for feature.
//
// The rule is 0072's exactly: team, enterprise and trial carry the five
// gated features; starter, cancelled and any unknown plan carry none. 0072's
// "trial" is a tenant whose plan column reads trial -- the column a sign-up
// writes -- and the back-fill seeded every one of those with the
// team-equivalent set, which 0075 later narrowed for trials of starter. A
// new sign-up's row is seeded from the plan it is a trial of (the chosen
// paid plan), so a trial of starter takes starter's none and a trial of team
// or enterprise takes the five -- consistent with the 0075 narrowing and with
// what EffectivePlan reads for that trial on the request path.
func IncludedFeatures(plan string) []string {
	switch plan {
	case "team", "enterprise", "trial":
		return []string{"ai_prompt", "edm", "siem", "ticketing", "sso"}
	default:
		return []string{}
	}
}

// Entitlement is one tenant_entitlements row: what a tenant may use for a
// product and how many seats it paid for.
type Entitlement struct {
	TenantID        uuid.UUID
	Product         string
	AllowedFeatures []string
	Seats           int
	Cycle           string
	ExpiresAt       *time.Time
	Pending         json.RawMessage
}

// TenantEntitlement reads the tenant's entitlement for one product. A tenant
// with no row for a product has bought nothing beyond that product's
// defaults; that is pgx.ErrNoRows here, which the caller distinguishes from a
// real failure.
func (db *DB) TenantEntitlement(ctx context.Context, tenantID uuid.UUID, product string) (Entitlement, error) {
	var e Entitlement
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select tenant_id, product, allowed_features, seats, cycle, expires_at, pending
			from tenant_entitlements where tenant_id = $1 and product = $2`, tenantID, product).
			Scan(&e.TenantID, &e.Product, &e.AllowedFeatures, &e.Seats, &e.Cycle, &e.ExpiresAt, &e.Pending)
	})
	if err != nil {
		return Entitlement{}, fmt.Errorf("store: tenant entitlement: %w", err)
	}
	return e, nil
}

// TenantEntitlements reads every product entitlement the tenant holds.
func (db *DB) TenantEntitlements(ctx context.Context, tenantID uuid.UUID) ([]Entitlement, error) {
	var out []Entitlement
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, product, allowed_features, seats, cycle, expires_at, pending
			from tenant_entitlements where tenant_id = $1
			order by product`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Entitlement
			if err := rows.Scan(&e.TenantID, &e.Product, &e.AllowedFeatures, &e.Seats,
				&e.Cycle, &e.ExpiresAt, &e.Pending); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenant entitlements: %w", err)
	}
	return out, nil
}

// SetTenantEntitlement upserts the tenant's entitlement for a product, keyed
// on (tenant_id, product). AllowedFeatures is written wholesale: the set a
// tenant may use is replaced, not merged.
func (db *DB) SetTenantEntitlement(ctx context.Context, tenantID uuid.UUID, e Entitlement) error {
	if e.Seats < 0 {
		return fmt.Errorf("store: negative seat count %d", e.Seats)
	}
	if e.AllowedFeatures == nil {
		e.AllowedFeatures = []string{}
	}
	if e.Cycle == "" {
		e.Cycle = "monthly"
	}
	if len(e.Pending) == 0 {
		e.Pending = json.RawMessage(`{}`)
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_entitlements
			    (id, tenant_id, product, allowed_features, seats, cycle, expires_at, pending, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, now())
			on conflict (tenant_id, product) do update set
			    allowed_features = excluded.allowed_features,
			    seats = excluded.seats, cycle = excluded.cycle,
			    expires_at = excluded.expires_at, pending = excluded.pending,
			    updated_at = now()`,
			NewID(), tenantID, e.Product, e.AllowedFeatures, e.Seats, e.Cycle, e.ExpiresAt, e.Pending)
		return err
	})
}

// FeatureAssignment is one feature_assignments row: a tenant has switched a
// feature on for one scope -- a device group or a single device.
type FeatureAssignment struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Scope    string // group | device
	TargetID string
	Product  string
	Feature  string
	Enabled  bool
}

// ListFeatureAssignments reads a tenant's feature assignments for a product,
// which is the set the resolver intersects with the entitlement.
func (db *DB) ListFeatureAssignments(ctx context.Context, tenantID uuid.UUID, product string) ([]FeatureAssignment, error) {
	var out []FeatureAssignment
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, scope, target_id, product, feature, enabled
			from feature_assignments where tenant_id = $1 and product = $2
			order by feature, scope, target_id`, tenantID, product)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a FeatureAssignment
			if err := rows.Scan(&a.ID, &a.TenantID, &a.Scope, &a.TargetID,
				&a.Product, &a.Feature, &a.Enabled); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list feature assignments: %w", err)
	}
	return out, nil
}

// SetFeatureAssignment upserts one assignment, keyed on the table's unique
// (tenant_id, product, scope, target_id, feature).
func (db *DB) SetFeatureAssignment(ctx context.Context, tenantID uuid.UUID, a FeatureAssignment) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into feature_assignments
			    (id, tenant_id, scope, target_id, product, feature, enabled, created_at, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, now(), now())
			on conflict (tenant_id, product, scope, target_id, feature) do update set
			    enabled = excluded.enabled, updated_at = now()`,
			NewID(), tenantID, a.Scope, a.TargetID, a.Product, a.Feature, a.Enabled)
		return err
	})
}

// PatcherSeatsInUse counts the patcher endpoints occupying a seat: every live
// one. patch_endpoints.retired_at is a TEXT column ported from SQLite where
// the empty string is the live state (not null, which is why this is ” and
// the DLP SeatsInUse is `is null`).
func (db *DB) PatcherSeatsInUse(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from patch_endpoints where tenant_id = $1 and retired_at = ''`, tenantID).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: patcher seats in use: %w", err)
	}
	return n, nil
}

// EntitledTenant is one row of AllEntitledTenants: a tenant and the feature
// set it is entitled to for a product, for the metering sweep.
type EntitledTenant struct {
	TenantID        uuid.UUID
	AllowedFeatures []string
}

// AllEntitledTenants lists every tenant with an entitlement for a product and
// the features it bought. System-scoped for the same reason DueBillingTenants
// is: the metering sweep has no tenant context of its own and this is the one
// query that looks across all of them. Everything the sweep then does per
// tenant runs under that tenant's own RLS.
func (db *DB) AllEntitledTenants(ctx context.Context, product string) ([]EntitledTenant, error) {
	var out []EntitledTenant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, allowed_features
			from tenant_entitlements where product = $1
			order by tenant_id`, product)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e EntitledTenant
			if err := rows.Scan(&e.TenantID, &e.AllowedFeatures); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: all entitled tenants: %w", err)
	}
	return out, nil
}

// MeterFeature is the distinct count of live endpoints a tenant has an
// effective paid feature switched on for, which is the DistinctEndpoints an
// invoice line charges. A device-scope assignment counts the one device; a
// group-scope assignment counts every live device in that group; a device
// that both its group and itself have the feature on is counted once.
//
// DLP joins feature_assignments to devices/device_groups and filters
// retired_at is null; patcher joins to patch_endpoints and filters
// retired_at = ” (the TEXT empty-string live state). An unknown product is
// an error, not a silent zero.
func (db *DB) MeterFeature(ctx context.Context, tenantID uuid.UUID, product, feature string) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		switch product {
		case "dlp":
			return tx.QueryRow(ctx, `
				select count(distinct d.id)
				from devices d
				join feature_assignments a
				  on a.tenant_id = d.tenant_id
				 and a.product = $2
				 and a.feature = $3
				 and a.enabled = true
				 and (
				      (a.scope = 'device' and a.target_id = d.id::text)
				   or (a.scope = 'group'  and a.target_id = d.device_group_id::text)
				 )
				where d.tenant_id = $1 and d.retired_at is null`, tenantID, product, feature).Scan(&n)
		case "patcher":
			return tx.QueryRow(ctx, `
				select count(distinct e.endpoint_id)
				from patch_endpoints e
				join feature_assignments a
				  on a.tenant_id = e.tenant_id
				 and a.product = $2
				 and a.feature = $3
				 and a.enabled = true
				 and (
				      (a.scope = 'device' and a.target_id = e.endpoint_id)
				   or (a.scope = 'group'
				       -- e.groups is a space-joined list (patch domain stores it
				       -- with strings.Join(groups, " ")). A bare substring match
				       -- (position(a.target_id in e.groups) > 0) over-counts when
				       -- one group id is a substring of another -- "g1" would
				       -- match inside "g12". Pad both the haystack and the needle
				       -- with a single space so a whole-token match is required:
				       -- " g1 " is not found inside " g12 g13 ".
				       and position(' ' || a.target_id || ' ' in ' ' || e.groups || ' ') > 0)
				 )
				where e.tenant_id = $1 and e.retired_at = ''`, tenantID, product, feature).Scan(&n)
		default:
			return fmt.Errorf("store: meter feature: unknown product %q", product)
		}
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("store: meter feature: %w", err)
	}
	return n, nil
}
