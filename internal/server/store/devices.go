package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (db *DB) CreateDeviceGroup(ctx context.Context, tenantID uuid.UUID, name string) (DeviceGroup, error) {
	g := DeviceGroup{ID: NewID(), TenantID: tenantID, Name: name}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_groups (id, tenant_id, name) values ($1, $2, $3)`,
			g.ID, g.TenantID, g.Name)
		return err
	})
	if err != nil {
		return DeviceGroup{}, fmt.Errorf("store: create device group: %w", err)
	}
	return g, nil
}

// EnrollDevice creates or re-binds a device.
//
// Upsert on (tenant_id, machine_id) rather than insert: a reinstalled agent
// presents the same hardware-derived machine id and must land on the existing
// row. Creating a second device would double-count the licence seat and split
// the machine's history across two records.
func (db *DB) EnrollDevice(ctx context.Context, d Device) (Device, error) {
	if d.Mode == "" {
		d.Mode = "monitor"
	}
	err := db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into devices (id, tenant_id, device_group_id, machine_id, hostname,
			                     os, os_version, agent_version, mode)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			on conflict (tenant_id, machine_id) do update
			set hostname      = excluded.hostname,
			    os            = excluded.os,
			    os_version    = excluded.os_version,
			    agent_version = excluded.agent_version,
			    -- A machine that re-enrolls is back; clear any quarantine.
			    quarantined_at    = null,
			    quarantine_reason = null
			returning id, enrolled_at, bundle_version`,
			NewID(), d.TenantID, d.DeviceGroupID, d.MachineID, d.Hostname,
			d.OS, d.OSVersion, d.AgentVersion, d.Mode,
		).Scan(&d.ID, &d.EnrolledAt, &d.BundleVersion)
	})
	if err != nil {
		return Device{}, fmt.Errorf("store: enroll device: %w", err)
	}
	return d, nil
}

func (db *DB) ListDevices(ctx context.Context, tenantID uuid.UUID) ([]Device, error) {
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, device_group_id, machine_id, hostname, os,
			       coalesce(os_version, ''), coalesce(agent_version, ''), mode,
			       bundle_version, enrolled_at, last_seen_at
			from devices
			order by hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.DeviceGroupID, &d.MachineID,
				&d.Hostname, &d.OS, &d.OSVersion, &d.AgentVersion, &d.Mode,
				&d.BundleVersion, &d.EnrolledAt, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// Heartbeat records liveness. Returns pgx.ErrNoRows when the device does not
// belong to the tenant, because RLS hides the row from the UPDATE.
//
// A device that checks in is, by definition, no longer missing, so this clears
// any quarantine. Quarantine is an alert about silence, not a punishment.
func (db *DB) Heartbeat(ctx context.Context, tenantID, deviceID uuid.UUID, at time.Time, bundleVersion int64) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices
			set last_seen_at = $2, bundle_version = $3,
			    quarantined_at = null, quarantine_reason = null
			where id = $1`,
			deviceID, at, bundleVersion)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// DeviceGroupOf returns the group a device belongs to, or nil for none.
func (db *DB) DeviceGroupOf(ctx context.Context, tenantID, deviceID uuid.UUID) (*uuid.UUID, error) {
	var groupID *uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select device_group_id from devices where id = $1`, deviceID).Scan(&groupID)
	})
	return groupID, err
}

// QuarantineStaleDevices flags devices that have not been seen since `cutoff`.
//
// Cross-tenant by design: this is a background sweep, not a request. A fleet
// going quiet is a signal -- a rollout that broke the agent, a group that lost
// network egress, machines that were decommissioned without being retired --
// and it must be visible in the console rather than showing up as devices that
// simply stop appearing in reports.
//
// Devices that have never checked in are measured from enrollment, so an
// installer that enrolls and then never runs again is caught too.
func (db *DB) QuarantineStaleDevices(ctx context.Context, cutoff time.Time, reason string) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices
			set quarantined_at = now(), quarantine_reason = $2
			where quarantined_at is null
			  and coalesce(last_seen_at, enrolled_at) < $1`,
			cutoff, reason)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	return n, err
}

// ListQuarantinedDevices returns the devices currently flagged, for the console.
func (db *DB) ListQuarantinedDevices(ctx context.Context, tenantID uuid.UUID) ([]Device, error) {
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, device_group_id, machine_id, hostname, os,
			       coalesce(os_version, ''), coalesce(agent_version, ''), mode,
			       bundle_version, enrolled_at, last_seen_at
			from devices
			where quarantined_at is not null
			order by last_seen_at nulls first`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.DeviceGroupID, &d.MachineID,
				&d.Hostname, &d.OS, &d.OSVersion, &d.AgentVersion, &d.Mode,
				&d.BundleVersion, &d.EnrolledAt, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}
