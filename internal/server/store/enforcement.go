package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Whether the fleet can enforce, as distinct from whether it is configured to.
//
// The two are different because enforcement on Windows runs through a kernel
// shim that may not be attached, and the agent fails open when it is not. See
// the header of 0024_enforcement_health.sql.

// EnforcementCapability is the fleet's ability to apply a verdict.
type EnforcementCapability struct {
	// InEnforce is live devices whose mode is enforce.
	InEnforce int
	// Blocking is how many of those reported an attached shim.
	Blocking int
	// Silent is the difference: devices the console shows as enforcing that
	// cannot block anything. The number this type exists for.
	Silent int
	// Monitoring is live devices in monitor mode. Not a problem -- they are
	// doing what they were told -- but the denominator matters when reading the
	// others.
	Monitoring int
}

// EnforcementState counts how much of a tenant's fleet can actually block.
//
// Devices that have never reported are excluded from Blocking but counted in
// InEnforce, deliberately: a device configured to enforce that has never said
// whether it can is not evidence that it can. Retired devices are excluded
// throughout, as everywhere else.
func (db *DB) EnforcementState(ctx context.Context, tenantID uuid.UUID) (EnforcementCapability, error) {
	var c EnforcementCapability
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) filter (where mode = 'enforce'),
			       count(*) filter (where mode = 'enforce' and health_shim_healthy),
			       count(*) filter (where mode = 'enforce' and not health_shim_healthy),
			       count(*) filter (where mode = 'monitor')
			from devices
			where retired_at is null`,
		).Scan(&c.InEnforce, &c.Blocking, &c.Silent, &c.Monitoring)
	})
	if err != nil {
		return EnforcementCapability{}, fmt.Errorf("store: enforcement state: %w", err)
	}
	return c, nil
}

// DevicesNotEnforcing names the devices configured to enforce that report no
// shim, for the operator who has the count and needs the machines.
//
// Capped: the answer to "four thousand devices cannot enforce" is not four
// thousand hostnames, it is that the driver did not install.
func (db *DB) DevicesNotEnforcing(ctx context.Context, tenantID uuid.UUID, limit int) ([]Device, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, machine_id, hostname, os,
			       coalesce(agent_version, ''), mode, last_seen_at
			from devices
			where retired_at is null and mode = 'enforce' and not health_shim_healthy
			order by last_seen_at desc nulls last
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.MachineID, &d.Hostname, &d.OS,
				&d.AgentVersion, &d.Mode, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: devices not enforcing: %w", err)
	}
	return out, nil
}
