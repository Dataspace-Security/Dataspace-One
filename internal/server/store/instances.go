package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DefaultInstanceStaleDays is how long a VDI desktop or cloud instance may be
// silent before the sweep retires it (0408).
const DefaultInstanceStaleDays = 7

// InstanceStaleDays is the tenant's setting; 0 turns the sweep off.
func (db *DB) InstanceStaleDays(ctx context.Context, tenantID uuid.UUID) (int, error) {
	days := DefaultInstanceStaleDays
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select instance_stale_days from coverage_settings where tenant_id = $1`, tenantID).Scan(&days)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return days, err
}

// SetInstanceStaleDays stores the setting.
func (db *DB) SetInstanceStaleDays(ctx context.Context, tenantID uuid.UUID, days int, by *uuid.UUID, now time.Time) error {
	if days < 0 || days > 365 {
		return fmt.Errorf("store: instance stale days must be between 0 and 365")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into coverage_settings (tenant_id, instance_stale_days, updated_by, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set instance_stale_days = excluded.instance_stale_days,
			    updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, days, by, now)
		return err
	})
}

// MinAgentVersion is the tenant's own minimum supported agent version (0471),
// "" when it has not set one.
func (db *DB) MinAgentVersion(ctx context.Context, tenantID uuid.UUID) (string, error) {
	v := ""
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select min_agent_version from coverage_settings where tenant_id = $1`, tenantID).Scan(&v)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return v, err
}

// SetMinAgentVersion stores the tenant's minimum supported agent version; ""
// clears it. The caller validates it (agentversion.ValidMinimum).
func (db *DB) SetMinAgentVersion(ctx context.Context, tenantID uuid.UUID, v string, by *uuid.UUID, now time.Time) error {
	if len(v) > 64 {
		return fmt.Errorf("store: minimum agent version is too long")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into coverage_settings (tenant_id, min_agent_version, updated_by, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set min_agent_version = excluded.min_agent_version,
			    updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, v, by, now)
		return err
	})
}

// StaleInstances lists live VDI and cloud devices silent since before cutoff
// (or never seen and enrolled before it), at most limit.
func (db *DB) StaleInstances(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from devices
			where instance_kind <> '' and retired_at is null
			  and coalesce(last_seen_at, enrolled_at) < $1
			order by coalesce(last_seen_at, enrolled_at)
			limit $2`, cutoff, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// RetireStaleInstance retires one VDI or cloud device as RetireDevice does --
// certificates revoked, out of patch scope, no longer a licence seat -- and
// marks it auto_retired, so the slot may enrol again (EnrollDevice).
func (db *DB) RetireStaleInstance(ctx context.Context, tenantID, deviceID uuid.UUID, days int) error {
	reason := fmt.Sprintf("stale instance: silent for more than %d days", days)
	_, err := db.retireDevice(ctx, tenantID, deviceID, reason, nil, true)
	return err
}
