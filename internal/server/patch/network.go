package patch

import (
	"context"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// NetworkLimit is one fleet or per-site bandwidth limit row.
type NetworkLimit struct {
	ID              uuid.UUID `json:"id"`
	TenantID        uuid.UUID `json:"tenant_id"`
	Scope           string    `json:"scope"`             // "fleet" | "site"
	Site            string    `json:"site,omitempty"`    // set when scope = "site"
	DownloadCapKbps int       `json:"download_cap_kbps"` // 0 = unlimited
	SpeedLimitKbps  int       `json:"speed_limit_kbps"`  // 0 = unlimited
	OverrideParent  bool      `json:"override_parent"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// FleetDownloadCap returns the tenant's fleet-wide download cap (0 = none set).
func (s *Service) FleetDownloadCap(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var cap int
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select coalesce((select download_cap_kbps from patch_network_limits
				where tenant_id = $1 and scope = 'fleet' limit 1), 0)`, tenantID).Scan(&cap)
		return err
	})
	return cap, err
}

// SiteLimit returns the site-specific limit row (empty row when none is set).
func (s *Service) SiteLimit(ctx context.Context, tenantID uuid.UUID, site string) (NetworkLimit, error) {
	nl := NetworkLimit{TenantID: tenantID, Scope: "site", Site: site}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, scope, site, download_cap_kbps, speed_limit_kbps, override_parent,
				created_by, created_at, updated_at
			from patch_network_limits
			where tenant_id = $1 and scope = 'site' and site = $2`, tenantID, site).
			Scan(&nl.ID, &nl.TenantID, &nl.Scope, &nl.Site, &nl.DownloadCapKbps,
				&nl.SpeedLimitKbps, &nl.OverrideParent, &nl.CreatedBy, &nl.CreatedAt, &nl.UpdatedAt)
	})
	if err != nil {
		return NetworkLimit{}, err
	}
	return nl, nil
}

// SetFleetDownloadCap upserts the fleet-wide cap.
func (s *Service) SetFleetDownloadCap(ctx context.Context, tenantID uuid.UUID, actor string, capKbps int) (NetworkLimit, error) {
	var out NetworkLimit
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_network_limits (id, tenant_id, scope, download_cap_kbps, created_by, created_at, updated_at)
			values ($1,$2,'fleet',$3,$4,$5,$5)
			on conflict (tenant_id, scope) do update set download_cap_kbps = $3, updated_at = $5`,
			store.NewID(), tenantID, capKbps, strings.TrimPrefix(actor, "user:"), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.network_fleet_cap_set",
			ObjectType: "network_limits", ObjectID: tenantID.String(),
			Details: map[string]any{"download_cap_kbps": capKbps}}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			select id, tenant_id, scope, site, download_cap_kbps, speed_limit_kbps, override_parent,
				created_by, created_at, updated_at
			from patch_network_limits
			where tenant_id = $1 and scope = 'fleet'`, tenantID).
			Scan(&out.ID, &out.TenantID, &out.Scope, &out.Site, &out.DownloadCapKbps,
				&out.SpeedLimitKbps, &out.OverrideParent, &out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
	})
	return out, err
}

// SetSiteLimit upserts a per-site limit row.
func (s *Service) SetSiteLimit(ctx context.Context, tenantID uuid.UUID, actor string, site string, capKbps, speedKbps int, override bool) (NetworkLimit, error) {
	if site == "" {
		return NetworkLimit{}, errf(ErrInvalid, "site is required for a per-site limit")
	}
	var out NetworkLimit
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_network_limits (id, tenant_id, scope, site, download_cap_kbps, speed_limit_kbps,
				override_parent, created_by, created_at, updated_at)
			values ($1,$2,'site',$3,$4,$5,$6,$7,$8,$8)
			on conflict (tenant_id, scope, site) do update set
				download_cap_kbps = $4, speed_limit_kbps = $5, override_parent = $6, updated_at = $8`,
			store.NewID(), tenantID, site, capKbps, speedKbps, override,
			strings.TrimPrefix(actor, "user:"), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.network_site_limit_set",
			ObjectType: "network_limits", ObjectID: tenantID.String() + "/" + site,
			Details: map[string]any{"site": site, "download_cap_kbps": capKbps,
				"speed_limit_kbps": speedKbps, "override_parent": override}}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			select id, tenant_id, scope, site, download_cap_kbps, speed_limit_kbps, override_parent,
				created_by, created_at, updated_at
			from patch_network_limits
			where tenant_id = $1 and scope = 'site' and site = $2`, tenantID, site).
			Scan(&out.ID, &out.TenantID, &out.Scope, &out.Site, &out.DownloadCapKbps,
				&out.SpeedLimitKbps, &out.OverrideParent, &out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
	})
	return out, err
}

// ListNetworkLimits returns every limit row for the tenant (fleet + sites).
func (s *Service) ListNetworkLimits(ctx context.Context, tenantID uuid.UUID) ([]NetworkLimit, error) {
	var out []NetworkLimit
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, scope, site, download_cap_kbps, speed_limit_kbps, override_parent,
				created_by, created_at, updated_at
			from patch_network_limits
			where tenant_id = $1
			order by (scope = 'fleet') desc, site`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var nl NetworkLimit
			if err := rows.Scan(&nl.ID, &nl.TenantID, &nl.Scope, &nl.Site, &nl.DownloadCapKbps,
				&nl.SpeedLimitKbps, &nl.OverrideParent, &nl.CreatedBy, &nl.CreatedAt, &nl.UpdatedAt); err != nil {
				return err
			}
			out = append(out, nl)
		}
		return rows.Err()
	})
	return out, err
}

// EffectiveDownloadCap resolves the download cap for a site: use the site row
// when it exists and overrides, else the fleet cap, else 0 (unlimited).
func (s *Service) EffectiveDownloadCap(ctx context.Context, tenantID uuid.UUID, site string) (int, error) {
	var cap int
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		cap, err = effectiveDownloadCapTx(ctx, tx, tenantID, site)
		return err
	})
	return cap, err
}

// effectiveDownloadCapTx is EffectiveDownloadCap inside the caller's
// transaction. Callers that already hold a transaction (ticketFor) must use
// it: opening a second pool connection while holding one deadlocks once
// concurrent syncs hold every connection.
func effectiveDownloadCapTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, site string) (int, error) {
	var cap int
	err := func() error {
		err := tx.QueryRow(ctx, `
			select coalesce(
				(select download_cap_kbps from patch_network_limits
				 where tenant_id = $1 and scope = 'site' and site = $2 and override_parent limit 1),
				(select download_cap_kbps from patch_network_limits
				 where tenant_id = $1 and scope = 'fleet' limit 1),
				0)`, tenantID, site).Scan(&cap)
		return err
	}()
	return cap, err
}

// EffectiveSpeedLimit resolves the per-site download speed limit.
func (s *Service) EffectiveSpeedLimit(ctx context.Context, tenantID uuid.UUID, site string) (int, error) {
	var limit int
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		limit, err = effectiveSpeedLimitTx(ctx, tx, tenantID, site)
		return err
	})
	return limit, err
}

// effectiveSpeedLimitTx is EffectiveSpeedLimit inside the caller's transaction.
func effectiveSpeedLimitTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, site string) (int, error) {
	var limit int
	err := func() error {
		err := tx.QueryRow(ctx, `
			select coalesce(
				(select speed_limit_kbps from patch_network_limits
				 where tenant_id = $1 and scope = 'site' and site = $2 and override_parent limit 1),
				(select speed_limit_kbps from patch_network_limits
				 where tenant_id = $1 and scope = 'fleet' limit 1),
				0)`, tenantID, site).Scan(&limit)
		return err
	}()
	return limit, err
}
