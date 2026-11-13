package store

import (
	"context"
	"fmt"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The data-residency pin on tenants (0088): which region a tenant's objects
// may live in, and the two acts that read and change it.
//
// The read is a tenants-row read under the tenant's own RLS, the same way
// GetTenant reads it; the write is the platform act, the same way the
// suspension and dunning columns on the same row are written -- through the
// system pool, off the platform plane, onto the platform_audit chain. What
// the pin routes is code, not schema: the storage backends resolve it
// (internal/objstore's Residency router), and a pin naming a region the
// deployment does not run is refused at write time, not discovered as a
// silent fall-back to the home store.

// DataResidencyRegionPattern is the shape a region label may take: the cloud
// region codes the sign-up form already offers (ap-south-1, eu-central-1,
// us-west-2 -- signup.go's signupRegions) plus whatever a deployment adds as
// it runs more regions. A label that does not parse is refused here, the
// way SetWorkingHours checks its own shape before writing: a label no store
// could serve is not a pin worth storing.
var DataResidencyRegionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$`)

// DataResidency reads the caller's own tenant's pin: the region its objects
// must live in, "" for none, which the storage router answers with the
// deployment's home region. A tenant reads its own row through RLS the way
// GetTenant does; nobody else's pin is a row this read can see.
func (db *DB) DataResidency(ctx context.Context, tenantID uuid.UUID) (string, error) {
	var pin string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select coalesce(data_residency, '') from tenants where id = $1`, tenantID,
		).Scan(&pin)
	})
	if err != nil {
		return "", fmt.Errorf("store: data residency: %w", err)
	}
	return pin, nil
}

// TenantResidency is one row of ListTenantResidency: a tenant's region and
// its pin, for the platform read.
type TenantResidency struct {
	TenantID uuid.UUID
	Slug     string
	Region   string
	// DataResidency is "" when no pin is set: the tenant lives in its
	// region's store, which for a single-region deployment is the home one.
	DataResidency string
}

// ListTenantResidency lists every tenant's pin, for the operator's read side
// of the control. System-scoped, the same reasoning DueBillingTenants gives:
// the read has no tenant of its own and looks across all of them. Deleted
// tenants still carry their pin and are listed: a residency contract that
// outlived a workspace is a fact an operator settling the tenant's data
// still needs.
func (db *DB) ListTenantResidency(ctx context.Context) ([]TenantResidency, error) {
	var out []TenantResidency
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, slug, coalesce(region, ''), coalesce(data_residency, '')
			from tenants
			where deleted_at is null
			order by slug`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t TenantResidency
			if err := rows.Scan(&t.TenantID, &t.Slug, &t.Region, &t.DataResidency); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list tenant residency: %w", err)
	}
	return out, nil
}

// SetTenantDataResidency is the platform act of pinning (or, with "",
// un-pinning) one tenant to a data region. A non-empty label must parse, for
// the reason DataResidencyRegionPattern gives: the write is where a bad label
// is caught, because the read it would mis-answer silently is a write.
//
// System-scoped, for the reason the account operations in account.go give:
// the pin is a contract the operator, not the tenant, writes, and tenants is
// a forced-RLS table whose only cross-tenant write path is the one that runs
// under the system role.
func (db *DB) SetTenantDataResidency(ctx context.Context, tenantID uuid.UUID, region string) error {
	if region != "" && !DataResidencyRegionPattern.MatchString(region) {
		return fmt.Errorf("store: data-residency region %q is not a region label", region)
	}
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenants set data_residency = $2 where id = $1`, tenantID, region)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
