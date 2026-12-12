package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Taking a device out of service.
//
// Two operations, deliberately distinct. See the header of
// 0019_device_retirement.sql for why conflating them is wrong in both
// directions.
//
//	RevokeDeviceCertificates -- cut off the current credential. The machine may
//	                            re-enroll and be issued a fresh one.
//	RetireDevice             -- revoke, and refuse this machine id from now on.

// ErrDeviceNotFound is returned when the device does not exist for this tenant.
// Not "no rows": at this layer the caller wants to send a 404, and pgx.ErrNoRows
// arriving from three different statements in one function is a worse thing to
// reason about than a named error.
var ErrDeviceNotFound = errors.New("store: device not found")

// RetirementReasonMax matches the check constraint in 0019.
const RetirementReasonMax = 500

// RetireDevice revokes every live certificate and blocks re-enrollment.
//
// Both in one transaction, and that is the whole point of the function existing
// rather than the caller doing two calls. Retiring without revoking leaves the
// stolen machine's current certificate working until it expires -- up to thirty
// days of the exact access the operator just tried to stop. Revoking without
// retiring lets it back in with the next token. A caller that has to remember to
// do both will eventually not.
//
// Returns how many certificates were revoked, which is zero for a device that
// enrolled and never completed, and which the console shows because "retired, 0
// certificates revoked" and "retired, 1 revoked" are different situations.
func (db *DB) RetireDevice(ctx context.Context, tenantID, deviceID uuid.UUID, reason string, by *uuid.UUID) (int64, error) {
	return db.retireDevice(ctx, tenantID, deviceID, reason, by, false)
}

// retireDevice is RetireDevice; auto marks a retirement the stale-instance
// sweep made (0408), which lets the slot enrol again. Set in the same
// statement, so a device is never retired with the wrong kind of retirement.
func (db *DB) retireDevice(ctx context.Context, tenantID, deviceID uuid.UUID, reason string, by *uuid.UUID, auto bool) (int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return 0, errors.New("store: a retirement reason is required")
	}
	if len(reason) > RetirementReasonMax {
		return 0, fmt.Errorf("store: retirement reason is longer than %d characters", RetirementReasonMax)
	}

	var revoked int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices
			set retired_at = now(), retirement_reason = $2, retired_by = $3, auto_retired = $4
			where id = $1 and retired_at is null`,
			deviceID, reason, by, auto)
		if err != nil {
			return fmt.Errorf("retire device: %w", err)
		}
		if tag.RowsAffected() == 0 {
			// Either it is not this tenant's device -- RLS hid it -- or it is
			// already retired. Both are "nothing to do here" to the caller, and
			// distinguishing them would tell an unauthorised caller that a device
			// id exists in some other tenant.
			return ErrDeviceNotFound
		}

		// Certificates are revoked in the same transaction, through the same
		// tenant-bound connection. RevokeDeviceCertificates uses the system role
		// and its own transaction, which would leave a window where the device
		// is retired and its certificate still works.
		tag, err = tx.Exec(ctx, `
			update device_certificates
			set revoked_at = now(), revocation_reason = $2
			where device_id = $1 and revoked_at is null`,
			deviceID, "device retired: "+reason)
		if err != nil {
			return fmt.Errorf("revoke certificates: %w", err)
		}
		revoked = tag.RowsAffected()

		// A retired device leaves patch scope too. Its patch endpoint is the
		// row ring targeting, dispatch and the billable-endpoint count read, so
		// leaving it live kept a machine that is no longer ours as a rollout
		// candidate and as a Patcher charge. Its unfinished targets become
		// exceptions, which the rollout engine counts as skipped, so a ring is
		// not held open by a machine that will never answer. A device that was
		// never a patch endpoint matches nothing.
		const stamp = `to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
		if _, err := tx.Exec(ctx, `
			update patch_targets
			set state = 'exception', detail = 'device retired: ' || $2,
			    command_id = null, assigned_at = '', updated_at = `+stamp+`
			where endpoint_id = $1 and state in ('pending', 'assigned')`,
			deviceID.String(), reason); err != nil {
			return fmt.Errorf("retire device: patch targets: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			update patch_endpoints
			set retired_at = `+stamp+`, retired_reason = $2
			where endpoint_id = $1 and retired_at = ''`,
			deviceID.String(), reason); err != nil {
			return fmt.Errorf("retire device: patch endpoint: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

// ReinstateDevice clears the retirement so the machine may enroll again.
//
// It deliberately does not un-revoke anything. A certificate revoked because a
// laptop was believed stolen does not become trustworthy because the laptop came
// back; the machine enrolls afresh and is issued a new one, and the old serial
// stays revoked in the record. Reversing a revocation would also be the one
// operation in this file that makes the audit trail say something untrue.
func (db *DB) ReinstateDevice(ctx context.Context, tenantID, deviceID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices
			set retired_at = null, retirement_reason = null, retired_by = null
			where id = $1 and retired_at is not null`,
			deviceID)
		if err != nil {
			return fmt.Errorf("store: reinstate device: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrDeviceNotFound
		}
		return nil
	})
}

// RevokeDeviceCertificatesFor revokes a device's live certificates without
// retiring it.
//
// The suspected-key-compromise case: the machine is still ours, it should stop
// using this credential, and IT will re-enroll it. Tenant-scoped, unlike the
// older RevokeDeviceCertificates which runs as the system role for the
// enrollment path's own use.
func (db *DB) RevokeDeviceCertificatesFor(ctx context.Context, tenantID, deviceID uuid.UUID, reason string) (int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return 0, errors.New("store: a revocation reason is required")
	}

	var revoked int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Confirm the device is this tenant's before reporting a count. Without
		// this, revoking a device id belonging to another tenant would return a
		// cheerful zero rather than a 404, and the caller could probe for ids.
		var exists bool
		if err := tx.QueryRow(ctx,
			`select true from devices where id = $1`, deviceID).Scan(&exists); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDeviceNotFound
			}
			return err
		}

		tag, err := tx.Exec(ctx, `
			update device_certificates
			set revoked_at = now(), revocation_reason = $2
			where device_id = $1 and revoked_at is null`,
			deviceID, reason)
		if err != nil {
			return fmt.Errorf("store: revoke certificates: %w", err)
		}
		revoked = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

// DeviceByID returns one device, retirement included.
func (db *DB) DeviceByID(ctx context.Context, tenantID, deviceID uuid.UUID) (Device, error) {
	var d Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var reason *string
		err := tx.QueryRow(ctx, `
			select devices.id, devices.tenant_id, device_group_id, machine_id, hostname, os,
			       coalesce(os_version, ''), coalesce(agent_version, ''), mode,
			       bundle_version, enrolled_at, last_seen_at, rollout_ring, ring_pinned,
			       health_extension_ok, health_content_version, health_content_rejected,
			       retired_at, retirement_reason, retired_by, coalesce(rb.email, ''),
			       uninstalled_at
			from devices
			left join users rb on rb.id = retired_by
			where devices.id = $1`, deviceID,
		).Scan(&d.ID, &d.TenantID, &d.DeviceGroupID, &d.MachineID, &d.Hostname,
			&d.OS, &d.OSVersion, &d.AgentVersion, &d.Mode, &d.BundleVersion,
			&d.EnrolledAt, &d.LastSeenAt, &d.RolloutRing, &d.RingPinned,
			&d.ExtensionOK, &d.ContentVersion, &d.ContentRejected,
			&d.RetiredAt, &reason, &d.RetiredBy, &d.RetiredByEmail, &d.UninstalledAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceNotFound
		}
		if reason != nil {
			d.RetirementReason = *reason
		}
		return err
	})
	if err != nil {
		return Device{}, err
	}
	return d, nil
}

// LiveCertificateCount is how many unrevoked, unexpired certificates a device
// holds. The console shows it beside the retire control, because the honest
// question before cutting a machine off is "what am I actually cutting off".
func (db *DB) LiveCertificateCount(ctx context.Context, tenantID, deviceID uuid.UUID, now time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from device_certificates
			where device_id = $1 and revoked_at is null and not_after > $2`,
			deviceID, now).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: count live certificates: %w", err)
	}
	return n, nil
}

// PatchRingCounts is how a patch deployment's targets stand in one ring.
type PatchRingCounts struct {
	Total, Installed, Failed int
}

// PatchRingCountsFor counts a deployment's targets per ring: all of them,
// those installed or verified, and those that failed. The release page
// reads it for the ring cards and the Installed / failed / not back checks.
func (db *DB) PatchRingCountsFor(ctx context.Context, tenantID uuid.UUID, deploymentID string) (map[int]PatchRingCounts, error) {
	out := map[int]PatchRingCounts{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select ring, count(*),
			       count(*) filter (where state in ('installed', 'verified')),
			       count(*) filter (where state = 'failed')
			from patch_targets
			where deployment_id = $1
			group by ring`, deploymentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ring int
			var c PatchRingCounts
			if err := rows.Scan(&ring, &c.Total, &c.Installed, &c.Failed); err != nil {
				return err
			}
			out[ring] = c
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: patch ring counts: %w", err)
	}
	return out, nil
}
