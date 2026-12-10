package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Offline bundles, licence renewals and distribution regions (0613).

// AirgapImport is one imported offline bundle.
type AirgapImport struct {
	ID           uuid.UUID       `json:"id"`
	BundleID     string          `json:"bundle_id"`
	Kind         string          `json:"kind"`
	IssuedAt     time.Time       `json:"issued_at"`
	ExpiresAt    time.Time       `json:"expires_at"`
	KeyID        string          `json:"key_id"`
	Sections     []string        `json:"sections"`
	AgentVersion string          `json:"agent_version,omitempty"`
	Summary      json.RawMessage `json:"summary"`
	ImportedBy   string          `json:"imported_by"`
	ImportedAt   time.Time       `json:"imported_at"`
}

// ErrBundleImported is a bundle id this workspace already imported.
var ErrBundleImported = errors.New("store: this bundle was already imported")

// RecordAirgapImport stores an import.
func (db *DB) RecordAirgapImport(ctx context.Context, tenantID uuid.UUID, a AirgapImport) error {
	if a.Sections == nil {
		a.Sections = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into airgap_imports (tenant_id, id, bundle_id, kind, issued_at, expires_at, key_id, sections, agent_version, summary, imported_by, imported_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			tenantID, a.ID, a.BundleID, a.Kind, a.IssuedAt, a.ExpiresAt, a.KeyID, a.Sections, a.AgentVersion, rawOr(a.Summary, "{}"),
			a.ImportedBy, a.ImportedAt)
		return err
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return ErrBundleImported
	}
	return err
}

// ListAirgapImports lists imports, newest first.
func (db *DB) ListAirgapImports(ctx context.Context, tenantID uuid.UUID) ([]AirgapImport, error) {
	out := []AirgapImport{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, bundle_id, kind, issued_at, expires_at, key_id, sections, agent_version, summary, imported_by, imported_at
			from airgap_imports order by imported_at desc limit 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a AirgapImport
			if err := rows.Scan(&a.ID, &a.BundleID, &a.Kind, &a.IssuedAt, &a.ExpiresAt, &a.KeyID, &a.Sections, &a.AgentVersion,
				&a.Summary, &a.ImportedBy, &a.ImportedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// PutLicenseRenewal stores an uploaded licence renewal (system pool: the
// licence is the deployment's, not a workspace's).
func (db *DB) PutLicenseRenewal(ctx context.Context, licenseID, token string, expires time.Time, by string, at time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into license_renewals (license_id, token, expires_at, uploaded_by, uploaded_at) values ($1, $2, $3, $4, $5)`,
			licenseID, token, expires, by, at)
		return err
	})
}

// LicenseRenewals lists stored renewal tokens, latest expiry first.
func (db *DB) LicenseRenewals(ctx context.Context) ([]string, error) {
	var out []string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select token from license_renewals order by expires_at desc, uploaded_at desc limit 20`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// DistributionRegion is one region's endpoints and sites.
type DistributionRegion struct {
	Region         string    `json:"region"`
	ObjectStoreURL string    `json:"object_store_url"`
	IsDefault      bool      `json:"is_default"`
	Sites          []string  `json:"sites"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// PutDistributionRegion saves a region and replaces its sites. Making it
// the default clears the default flag on the others.
func (db *DB) PutDistributionRegion(ctx context.Context, tenantID uuid.UUID, r DistributionRegion) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if r.IsDefault {
			if _, err := tx.Exec(ctx, `update distribution_regions set is_default = false where region <> $1 and is_default`, r.Region); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			insert into distribution_regions (tenant_id, region, object_store_url, is_default, updated_at) values ($1, $2, $3, $4, now())
			on conflict (tenant_id, region) do update set object_store_url = excluded.object_store_url,
				is_default = excluded.is_default, updated_at = now()`, tenantID, r.Region, r.ObjectStoreURL, r.IsDefault); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from distribution_region_sites where region = $1`, r.Region); err != nil {
			return err
		}
		for _, s := range r.Sites {
			// A site belongs to one region: moving it here takes it from another.
			if _, err := tx.Exec(ctx, `
				insert into distribution_region_sites (tenant_id, site, region) values ($1, $2, $3)
				on conflict (tenant_id, site) do update set region = excluded.region`, tenantID, s, r.Region); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteDistributionRegion removes a region (its site mapping goes with it).
func (db *DB) DeleteDistributionRegion(ctx context.Context, tenantID uuid.UUID, region string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from distribution_regions where region = $1`, region)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrContainerNotFound
		}
		return err
	})
}

// ListDistributionRegions lists regions with their sites.
func (db *DB) ListDistributionRegions(ctx context.Context, tenantID uuid.UUID) ([]DistributionRegion, error) {
	out := []DistributionRegion{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select r.region, r.object_store_url, r.is_default, r.updated_at,
			       coalesce(array_agg(s.site order by s.site) filter (where s.site is not null), '{}')
			from distribution_regions r left join distribution_region_sites s on s.tenant_id = r.tenant_id and s.region = r.region
			group by r.region, r.object_store_url, r.is_default, r.updated_at order by r.region`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r DistributionRegion
			if err := rows.Scan(&r.Region, &r.ObjectStoreURL, &r.IsDefault, &r.UpdatedAt, &r.Sites); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DistributionFor is the region a device fetches from: its patch site's
// region, else the default region; with that region's object store and the
// patch relays at any site in the region (the device itself excluded). Nil
// when the workspace has no regions.
func (db *DB) DistributionFor(ctx context.Context, tenantID, deviceID uuid.UUID) (*protocol.DistributionSettings, error) {
	var out *protocol.DistributionSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var region, store string
		err := tx.QueryRow(ctx, `
			select r.region, r.object_store_url
			from distribution_regions r
			where r.region = (
				select s.region from patch_endpoints e join distribution_region_sites s on s.site = e.site
				where e.endpoint_id = $1 limit 1)
			   or (r.is_default and not exists (
				select 1 from patch_endpoints e join distribution_region_sites s on s.site = e.site where e.endpoint_id = $1))
			order by r.is_default limit 1`, deviceID.String()).Scan(&region, &store)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &protocol.DistributionSettings{Region: region, ObjectStoreURL: store}
		rows, err := tx.Query(ctx, `
			select r.device_id, r.port, coalesce(f.ip_address, ''), r.gateway
			from patch_relays r
			join distribution_region_sites s on s.tenant_id = r.tenant_id and s.site = r.site
			left join device_facts f on f.tenant_id = r.tenant_id and f.device_id = r.device_id
			where s.region = $1 and r.device_id <> $2
			order by r.gateway desc, r.device_id limit 8`, region, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var port int
			var ip string
			var gateway bool
			if err := rows.Scan(&id, &port, &ip, &gateway); err != nil {
				return err
			}
			if ip == "" {
				continue
			}
			ep := protocol.RegionRelay{DeviceID: id.String(), Address: ip, Port: port, Gateway: gateway}
			out.Relays = append(out.Relays, ep)
		}
		return rows.Err()
	})
	return out, err
}
