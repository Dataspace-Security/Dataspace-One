package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The superadmin plane's store surface: the deployment-wide price catalogue
// (feature_prices, 0069) and the global kill switch (feature_kill_switches,
// 0074), plus a slug->id resolver for lifecycle acts named by slug in a
// request body.
//
// None of these is tenant-scoped: feature_prices and feature_kill_switches are
// deployment-wide (no tenant_id, no RLS), written through the system role by
// the superadmin console and read by the request path. Entitlement grant and
// revoke reuse SetTenantEntitlement/TenantEntitlement (entitlements.go) and
// tenant creation reuses CreateTenant (tenants.go); this file adds only what
// those do not already cover.

// FeaturePrice is one row of the deployment-wide price catalogue: a product's
// feature, whether it is a free default, and the per-endpoint monthly price in
// paise.
type FeaturePrice struct {
	Product    string `json:"product"`
	Feature    string `json:"feature"`
	PricePaise int64  `json:"price_paise"`
	IsDefault  bool   `json:"is_default"`
}

// ListFeaturePrices reads the whole catalogue in a stable order. Read through
// the system role, as every other access to this deployment-wide table is.
func (db *DB) ListFeaturePrices(ctx context.Context) ([]FeaturePrice, error) {
	var out []FeaturePrice
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select product, feature, price_paise, is_default
			from feature_prices
			order by product, feature`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p FeaturePrice
			if err := rows.Scan(&p.Product, &p.Feature, &p.PricePaise, &p.IsDefault); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list feature prices: %w", err)
	}
	return out, nil
}

// UpsertFeaturePrice writes one catalogue row, keyed on (product, feature).
// System-scoped: feature_prices grants insert/update to dlp_system only.
func (db *DB) UpsertFeaturePrice(ctx context.Context, p FeaturePrice) error {
	if p.PricePaise < 0 {
		return fmt.Errorf("store: negative price %d", p.PricePaise)
	}
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into feature_prices (product, feature, price_paise, is_default, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (product, feature) do update set
			    price_paise = excluded.price_paise,
			    is_default = excluded.is_default,
			    updated_at = now()`,
			p.Product, p.Feature, p.PricePaise, p.IsDefault)
		return err
	})
}

// DeleteFeaturePrice removes one catalogue row. A missing row is not an error:
// deleting what is already gone is the intended end state.
func (db *DB) DeleteFeaturePrice(ctx context.Context, product, feature string) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`delete from feature_prices where product = $1 and feature = $2`, product, feature)
		return err
	})
}

// KillSwitch is one row of the global kill switch: a product's feature (or the
// sentinel '*' for the whole product) force-disabled across the deployment.
type KillSwitch struct {
	Product string `json:"product"`
	Feature string `json:"feature"`
	Reason  string `json:"reason"`
}

// ListKillSwitches reads every active kill switch.
func (db *DB) ListKillSwitches(ctx context.Context) ([]KillSwitch, error) {
	var out []KillSwitch
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select product, feature, coalesce(reason, '')
			from feature_kill_switches
			order by product, feature`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k KillSwitch
			if err := rows.Scan(&k.Product, &k.Feature, &k.Reason); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list kill switches: %w", err)
	}
	return out, nil
}

// SetKillSwitch force-disables a product's feature (or the whole product with
// feature '*'), keyed on (product, feature). Idempotent: flipping an already-on
// switch just refreshes the reason.
func (db *DB) SetKillSwitch(ctx context.Context, product, feature, reason string) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var r *string
		if reason != "" {
			r = &reason
		}
		_, err := tx.Exec(ctx, `
			insert into feature_kill_switches (product, feature, reason, created_at)
			values ($1, $2, $3, now())
			on conflict (product, feature) do update set reason = excluded.reason`,
			product, feature, r)
		return err
	})
}

// ClearKillSwitch lifts a kill switch. A missing row is not an error.
func (db *DB) ClearKillSwitch(ctx context.Context, product, feature string) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`delete from feature_kill_switches where product = $1 and feature = $2`, product, feature)
		return err
	})
}

// TenantIDBySlug resolves a tenant slug to its id for a platform act that
// names the tenant by slug in a request body -- the same standing the account
// operations have (the operator is not a user of the tenant). System-scoped:
// there is no tenant principal on the platform seam. pgx.ErrNoRows when no
// such live tenant exists.
func (db *DB) TenantIDBySlug(ctx context.Context, slug string) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select id from tenants where slug = $1 and deleted_at is null`, slug).Scan(&id)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}
