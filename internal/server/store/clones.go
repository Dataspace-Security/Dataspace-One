package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxClonesPerDay bounds how many devices one device's certificate may mint
// as clones in a day. A template VM cloned into a pool of a few dozen is
// normal; a stolen certificate used to fill the licence is not.
const MaxClonesPerDay = 200

// ErrCloneLimit is the daily clone bound reached for one original.
var ErrCloneLimit = errors.New("store: this device has been cloned too many times today")

// ErrNotAClone is a re-identification asked for the machine the original
// identity belongs to: nothing to split.
var ErrNotAClone = errors.New("store: the machine id is the original's")

// CloneRequest is the copy's own description of itself.
type CloneRequest struct {
	MachineID, Hostname, OS, OSVersion, AgentVersion string
}

// CloneDevice gives a copied machine its own device row, in the original's
// group and mode and linked to it. Idempotent on (tenant, machine id): a copy
// that asks again after a lost answer gets the same row back, and a machine
// id already enrolled is that device (re-bound to nothing new).
func (db *DB) CloneDevice(ctx context.Context, tenantID, originalID uuid.UUID, req CloneRequest, now time.Time) (Device, error) {
	var d Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var origMachine, mode string
		var group *uuid.UUID
		var retired bool
		err := tx.QueryRow(ctx, `
			select machine_id, mode, device_group_id, retired_at is not null
			from devices where id = $1 for update`, originalID).Scan(&origMachine, &mode, &group, &retired)
		if errors.Is(err, pgx.ErrNoRows) || retired {
			return ErrDeviceRetired
		}
		if err != nil {
			return err
		}
		if origMachine == req.MachineID {
			return ErrNotAClone
		}

		// Already split once (the answer was lost): hand back that device.
		err = tx.QueryRow(ctx, `
			select id, enrolled_at, bundle_version, retired_at is not null from devices
			where tenant_id = $1 and machine_id = $2`, tenantID, req.MachineID).
			Scan(&d.ID, &d.EnrolledAt, &d.BundleVersion, &retired)
		switch {
		case err == nil && retired:
			return ErrDeviceRetired
		case err == nil:
			d.TenantID, d.MachineID, d.Hostname, d.OS = tenantID, req.MachineID, req.Hostname, req.OS
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}

		var today int
		if err := tx.QueryRow(ctx, `
			select count(*) from devices
			where tenant_id = $1 and cloned_from_device_id = $2 and enrolled_at > $3`,
			tenantID, originalID, now.Add(-24*time.Hour)).Scan(&today); err != nil {
			return err
		}
		if today >= MaxClonesPerDay {
			return ErrCloneLimit
		}

		d = Device{TenantID: tenantID, DeviceGroupID: group, MachineID: req.MachineID, Hostname: req.Hostname,
			OS: req.OS, OSVersion: req.OSVersion, AgentVersion: req.AgentVersion, Mode: mode}
		if err := tx.QueryRow(ctx, `
			insert into devices (id, tenant_id, device_group_id, machine_id, hostname,
			                     os, os_version, agent_version, mode, cloned_from_device_id, enrolled_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			returning id, enrolled_at, bundle_version`,
			NewID(), tenantID, group, req.MachineID, req.Hostname, req.OS, req.OSVersion,
			req.AgentVersion, mode, originalID, now).Scan(&d.ID, &d.EnrolledAt, &d.BundleVersion); err != nil {
			return err
		}
		d.RolloutRing = RingForSizes(d.ID, ringSizesTx(ctx, tx, tenantID))
		_, err = tx.Exec(ctx, `update devices set rollout_ring = $2 where id = $1`, d.ID, d.RolloutRing)
		return err
	})
	return d, err
}
