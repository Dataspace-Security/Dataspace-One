package patch

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Emergency stops at three scopes (PRD 22).
//
//   - Platform: the operator's kill switch for product "patcher", feature
//     "install" (or the whole product, "*"), set on the operator plane
//     (POST /api/v1/platform/kill-switch). It stops new installs in every
//     workspace. The table is not tenant-scoped and the app role may read
//     it, so the check runs inside the tenant transaction.
//   - Workspace: InstallHalt (halt.go).
//   - Device: a row in patch_device_halts. It stops new installs on that
//     one machine, say while someone investigates it, and leaves the rest
//     of the fleet patching.
//
// Each stops dispatch of new commands and makes the live install check
// (InstallAllowed) refuse, so a package staged earlier does not start
// either. An install already running is left to finish or time out, as
// with the workspace halt: killing an installer half way leaves the machine
// worse off.

// GlobalStopFeature is the kill-switch feature name of the platform-wide
// install stop.
const GlobalStopFeature = "install"

const globalStopRefusal = "patch installs are stopped for every workspace by the platform operator"

// globalStopTx reports whether the platform-wide stop is on.
func globalStopTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `select exists (select 1 from feature_kill_switches
		where product = 'patcher' and feature in ($1, '*'))`, GlobalStopFeature).Scan(&on)
	return on, err
}

// GlobalStop reads the platform-wide stop (for the console banner).
func (s *Service) GlobalStop(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var on bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		on, err = globalStopTx(ctx, tx)
		return err
	})
	return on, err
}

// DeviceHalt is one device's emergency stop.
type DeviceHalt struct {
	DeviceID string    `json:"device_id"`
	Hostname string    `json:"hostname,omitempty"`
	HaltedAt time.Time `json:"halted_at"`
	HaltedBy string    `json:"halted_by"`
	Reason   string    `json:"reason"`
}

// ListDeviceHalts returns every stopped device.
func (s *Service) ListDeviceHalts(ctx context.Context, tenantID uuid.UUID) ([]DeviceHalt, error) {
	out := []DeviceHalt{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select h.device_id::text, coalesce(d.hostname, ''), h.halted_at, h.halted_by, h.reason
			from patch_device_halts h left join devices d on d.id = h.device_id
			order by h.halted_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h DeviceHalt
			if err := rows.Scan(&h.DeviceID, &h.Hostname, &h.HaltedAt, &h.HaltedBy, &h.Reason); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

// SetDeviceHalt stops or resumes new installs on one device. Stopping pulls
// the device's assigned targets back to pending, superseding the commands
// that were not yet taken, exactly as the workspace halt does.
func (s *Service) SetDeviceHalt(ctx context.Context, tenantID uuid.UUID, actor string, deviceID uuid.UUID, halt bool, reason string) error {
	if err := requireReason(reason); err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		return errf(ErrInvalid, "a reason is at most 500 characters")
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1)`, deviceID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errf(ErrNotFound, "device %s", deviceID)
		}
		if !halt {
			tag, err := tx.Exec(ctx, `delete from patch_device_halts where device_id = $1`, deviceID)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.device_install_resume",
				ObjectType: "device", ObjectID: deviceID.String(), Details: map[string]any{"reason": reason}})
		}
		tag, err := tx.Exec(ctx, `insert into patch_device_halts (tenant_id, device_id, halted_by, reason)
			values ($1, $2, $3, $4) on conflict (tenant_id, device_id) do nothing`, tenantID, deviceID, actor, reason)
		if err != nil || tag.RowsAffected() == 0 {
			return err // already stopped: the first stop stands
		}
		if _, err := tx.Exec(ctx, `
			update device_commands set completed_at = now(), error = 'superseded: installs stopped on this device'
			where completed_at is null and id in (
				select command_id from patch_targets where endpoint_id = $1 and state = 'assigned' and command_id is not null)`,
			deviceID.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update patch_targets set state = 'pending', assigned_at = '', command_id = null, updated_at = $2,
				detail = 'requeued because installs were stopped on this device'
			where endpoint_id = $1 and state = 'assigned'`, deviceID.String(), s.nowStr()); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.device_install_halt",
			ObjectType: "device", ObjectID: deviceID.String(), Details: map[string]any{"reason": reason}})
	})
}

func deviceHaltedTx(ctx context.Context, tx pgx.Tx, deviceID string) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `select exists (select 1 from patch_device_halts where device_id::text = $1)`, deviceID).Scan(&on)
	return on, err
}

// installGateTx is every stop that applies to one device right now, other
// than the workspace halt (which the callers already check once per pass):
// the platform stop, the device's own stop, and a blackout over its group.
// It returns why an install may not start, or "".
func installGateTx(ctx context.Context, tx pgx.Tx, deviceID string, now time.Time, emergency bool) (string, error) {
	if on, err := globalStopTx(ctx, tx); err != nil || on {
		if on {
			return globalStopRefusal, nil
		}
		return "", err
	}
	if on, err := deviceHaltedTx(ctx, tx, deviceID); err != nil || on {
		if on {
			return "installs are stopped on this device", nil
		}
		return "", err
	}
	gid, err := deviceGroupTx(ctx, tx, deviceID)
	if err != nil {
		return "", err
	}
	if b, held, err := blackoutHoldTx(ctx, tx, gid, now, emergency); err != nil || held {
		if held {
			return "inside the blackout " + b.Name, nil
		}
		return "", err
	}
	return "", nil
}
