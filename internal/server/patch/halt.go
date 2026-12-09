package patch

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// InstallHalt is the one workspace control that stops new patch installs.
// A missing row is not a halt. An install already running is left to finish
// or time out; this does not cancel it, and it is not a second switch beside
// a deployment's own pause.
type InstallHalt struct {
	Halted   bool      `json:"halted"`
	HaltedAt time.Time `json:"halted_at,omitempty"`
	HaltedBy string    `json:"halted_by,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

const installHaltRefusal = "new patch installs are halted for this workspace; an install already running finishes or times out"

func installHalted(ctx context.Context, tx pgx.Tx) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, `select count(*) from patch_install_halt`).Scan(&n)
	return n > 0, err
}

func refuseIfInstallHalted(ctx context.Context, tx pgx.Tx) error {
	halted, err := installHalted(ctx, tx)
	if err != nil {
		return err
	}
	if halted {
		return errf(ErrConflict, installHaltRefusal)
	}
	// The platform operator's stop covers every workspace (stops.go).
	if on, err := globalStopTx(ctx, tx); err != nil {
		return err
	} else if on {
		return errf(ErrConflict, globalStopRefusal)
	}
	return nil
}

// InstallHalt reads the workspace halt, or a zero value when installs may start.
func (s *Service) InstallHalt(ctx context.Context, tenantID uuid.UUID) (InstallHalt, error) {
	var out InstallHalt
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = readInstallHalt(ctx, tx)
		return err
	})
	return out, err
}

func readInstallHalt(ctx context.Context, tx pgx.Tx) (InstallHalt, error) {
	var out InstallHalt
	err := tx.QueryRow(ctx, `select halted_at, halted_by, reason from patch_install_halt`).
		Scan(&out.HaltedAt, &out.HaltedBy, &out.Reason)
	if noRows(err) {
		return InstallHalt{}, nil
	}
	if err != nil {
		return InstallHalt{}, err
	}
	out.Halted = true
	return out, nil
}

// SetInstallHalt engages or clears the workspace halt. The first person to
// halt it is the one recorded; halting again does not replace who or when.
// Clearing when nothing is halted does nothing. Both changes that do
// something are audited with the reason.
func (s *Service) SetInstallHalt(ctx context.Context, tenantID uuid.UUID, actor string, halt bool, reason string) (InstallHalt, error) {
	if err := requireReason(reason); err != nil {
		return InstallHalt{}, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		return InstallHalt{}, errf(ErrInvalid, "a reason is at most 500 characters")
	}
	var out InstallHalt
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := readInstallHalt(ctx, tx)
		if err != nil {
			return err
		}
		if halt && cur.Halted {
			out = cur
			return nil
		}
		if !halt && !cur.Halted {
			out = InstallHalt{}
			return nil
		}
		if halt {
			if err := tx.QueryRow(ctx, `
				insert into patch_install_halt (tenant_id, halted_at, halted_by, reason)
				values ($1, now(), $2, $3)
				returning halted_at, halted_by, reason`,
				tenantID, actor, reason).Scan(&out.HaltedAt, &out.HaltedBy, &out.Reason); err != nil {
				return err
			}
			out.Halted = true
			// Pull assigned targets back to pending. DispatchPending refuses
			// while halted, and the live install check rejects a stale command.
			if _, err := tx.Exec(ctx, `
				update patch_targets
				set state = 'pending', assigned_at = '', updated_at = now(),
				    detail = 'requeued because workspace installs were halted'
				where state = 'assigned'`); err != nil {
				return err
			}
			return s.audit(ctx, tx, tenantID, ev{
				Actor: actor, Action: "patch.install_halt", ObjectType: "workspace", ObjectID: tenantID.String(),
				Details: map[string]any{"reason": reason},
			})
		}
		if _, err := tx.Exec(ctx, `delete from patch_install_halt`); err != nil {
			return err
		}
		out = InstallHalt{}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.install_resume", ObjectType: "workspace", ObjectID: tenantID.String(),
			Details: map[string]any{
				"reason":    reason,
				"halted_by": cur.HaltedBy,
				"halted_at": cur.HaltedAt.UTC().Format(time.RFC3339),
			},
		})
	})
	return out, err
}
