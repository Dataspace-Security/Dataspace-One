package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FlagOverride is one operator override of a feature flag's default
// (migration 0591). TenantID is nil for the deployment-wide override.
type FlagOverride struct {
	Flag       string     `json:"flag"`
	TenantID   *uuid.UUID `json:"tenant_id,omitempty"`
	TenantSlug string     `json:"tenant_slug,omitempty"`
	Enabled    bool       `json:"enabled"`
	Note       string     `json:"note"`
	UpdatedBy  string     `json:"updated_by"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// ListFlagOverrides returns every override, global and per tenant. System
// scope: the platform console's view across tenants.
func (db *DB) ListFlagOverrides(ctx context.Context) ([]FlagOverride, error) {
	var out []FlagOverride
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select flag, null::uuid, '', enabled, note, updated_by, updated_at from feature_flags
			union all
			select f.flag, f.tenant_id, t.slug, f.enabled, f.note, f.updated_by, f.updated_at
			from tenant_feature_flags f join tenants t on t.id = f.tenant_id
			order by 1, 3`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o FlagOverride
			if err := rows.Scan(&o.Flag, &o.TenantID, &o.TenantSlug, &o.Enabled, &o.Note, &o.UpdatedBy, &o.UpdatedAt); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	return out, err
}

// FlagOverridesFor returns the global overrides and this tenant's own, read
// in the tenant's scope. global and tenant map flag name to enabled.
func (db *DB) FlagOverridesFor(ctx context.Context, tenantID uuid.UUID) (global, tenant map[string]bool, err error) {
	global, tenant = map[string]bool{}, map[string]bool{}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select flag, enabled, false from feature_flags
			union all
			select flag, enabled, true from tenant_feature_flags where tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var on, own bool
			if err := rows.Scan(&name, &on, &own); err != nil {
				return err
			}
			if own {
				tenant[name] = on
			} else {
				global[name] = on
			}
		}
		return rows.Err()
	})
	return global, tenant, err
}

// SetFlagOverride writes an override: deployment-wide when tenantID is nil.
func (db *DB) SetFlagOverride(ctx context.Context, flag string, tenantID *uuid.UUID, enabled bool, note, by string) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if tenantID == nil {
			_, err := tx.Exec(ctx, `
				insert into feature_flags (flag, enabled, note, updated_by) values ($1, $2, $3, $4)
				on conflict (flag) do update set enabled = $2, note = $3, updated_by = $4, updated_at = now()`,
				flag, enabled, note, by)
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into tenant_feature_flags (tenant_id, flag, enabled, note, updated_by) values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, flag) do update set enabled = $3, note = $4, updated_by = $5, updated_at = now()`,
			*tenantID, flag, enabled, note, by)
		return err
	})
}

// ClearFlagOverride removes an override, so the next level down applies.
func (db *DB) ClearFlagOverride(ctx context.Context, flag string, tenantID *uuid.UUID) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if tenantID == nil {
			_, err := tx.Exec(ctx, `delete from feature_flags where flag = $1`, flag)
			return err
		}
		_, err := tx.Exec(ctx, `delete from tenant_feature_flags where tenant_id = $1 and flag = $2`, *tenantID, flag)
		return err
	})
}
