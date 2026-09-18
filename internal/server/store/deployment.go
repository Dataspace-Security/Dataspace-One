package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Deployment is the installation's own identity row. See the header of
// 0022_deployment_identity.sql.
type Deployment struct {
	ID             uuid.UUID
	InstalledAt    time.Time
	ClockHighWater time.Time
	LicenseID      string
	LicenseSeenAt  *time.Time
}

// EstablishDeployment reads the installation's identity, creating it on a
// database that has none.
//
// Insert-if-absent and then read back, never upsert, for the same reason
// EstablishDeploymentKey is written that way: two replicas starting together on
// a fresh database both find no row and both try, and the primary key has to be
// what settles it. Overwriting would mint a second identity for an installation
// that already had one -- and a deployment whose id changes under it is a
// deployment whose bound licence stops verifying at a restart.
//
// System-scoped: this runs at startup, before any tenant is bound.
func (db *DB) EstablishDeployment(ctx context.Context, now time.Time) (Deployment, error) {
	var d Deployment
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into deployment (id, deployment_id, clock_high_water)
			values (1, $1, $2)
			on conflict (id) do nothing`, NewID(), now); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			select deployment_id, installed_at, clock_high_water,
			       coalesce(license_id, ''), license_seen_at
			from deployment where id = 1`,
		).Scan(&d.ID, &d.InstalledAt, &d.ClockHighWater, &d.LicenseID, &d.LicenseSeenAt)
	})
	if err != nil {
		return Deployment{}, fmt.Errorf("store: establish deployment: %w", err)
	}
	return d, nil
}

// AdvanceClock ratchets the observed-time high-water mark and returns where it
// now stands.
//
// `greatest` rather than a comparison in Go: two replicas stamp this
// concurrently, and the one that read an older value must not write it back.
// The returned value is what the licence is judged against, so a deployment
// whose clock has been moved backwards keeps being judged against the furthest
// forward it ever got.
func (db *DB) AdvanceClock(ctx context.Context, now time.Time) (time.Time, error) {
	var high time.Time
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			update deployment
			set clock_high_water = greatest(clock_high_water, $1)
			where id = 1
			returning clock_high_water`, now).Scan(&high)
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("store: advance clock: %w", err)
	}
	return high, nil
}

// RecordLicense notes which licence this deployment is running.
//
// Diagnostic only -- nothing reads it back to make a decision, because the file
// on disk is the licence and a row in the database claiming otherwise would be a
// second source of truth for the same question. It is here so that a support
// engineer holding a database dump, and no access to the customer's filesystem,
// can still say which licence was installed and when.
func (db *DB) RecordLicense(ctx context.Context, licenseID string, at time.Time) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update deployment set license_id = $1, license_seen_at = $2 where id = 1`,
			licenseID, at)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: record license: %w", err)
	}
	return nil
}

// SeatUsage answers the two questions the seat check asks, from one snapshot.
//
// `used` counts live devices across every tenant, because the licence covers the
// installation and a bank hosting three subsidiaries here bought one fleet, not
// three. Retired devices do not count: retirement is how an operator hands a
// seat back, which is a large part of why the console has the button.
//
// `known` says whether this machine id is already a device of this tenant. A
// reinstalled laptop lands on its existing row and consumes nothing, so a fleet
// sitting exactly on its cap must still be able to rebuild a machine -- refusing
// that would turn a licence boundary into a slow disarming of the endpoints that
// are already paid for.
//
// System-scoped, and deliberately so: no tenant-bound role can see across
// tenants, and a per-installation count is not a per-tenant fact. It returns two
// integers and no tenant data.
func (db *DB) SeatUsage(ctx context.Context, tenantID uuid.UUID, machineID string) (used int, known bool, err error) {
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where tenant_id = $1 and machine_id = $2) > 0
			from devices
			where retired_at is null`, tenantID, machineID).Scan(&used, &known)
	})
	if err != nil {
		return 0, false, fmt.Errorf("store: seat usage: %w", err)
	}
	return used, known, nil
}
