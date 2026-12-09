package patch

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RetryFailed re-assigns all targets in failed state back to assigned with a
// fresh attempt count. The deployment must be active or paused. Each retry is
// audited.
func (s *Service) RetryFailed(ctx context.Context, tenantID uuid.UUID, actor, id string) (int, error) {
	var retried int
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := refuseIfInstallHalted(ctx, tx); err != nil {
			return err
		}
		// Lock the deployment row.
		scanErr := tx.QueryRow(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id).Scan(new(int))
		if scanErr != nil {
			return scanErr
		}
		d, err := getDeployment(ctx, tx, id)
		if err != nil {
			return err
		}
		if d.State != "active" && d.State != "paused" {
			return errf(ErrConflict, "can only retry failed machines on an active or paused deployment (is %s)", d.State)
		}

		now := s.nowStr()
		// P5: return failed targets to pending so DispatchPending issues new
		// signed commands. Leaving them as "assigned" waited ~24h for an
		// assignment that was never sent.
		res, err := tx.Exec(ctx, `update patch_targets
			set state = 'pending', attempts = 0, detail = '', exit_code = 0, retry_held = false,
			    assigned_at = '', updated_at = $1, next_attempt_at = null, dead_lettered_at = null,
			    failure_class = ''
			where deployment_id = $2 and state = 'failed' and abandoned_at is null`,
			now, d.DeploymentID)
		if err != nil {
			return err
		}
		retried = int(res.RowsAffected())

		if retried > 0 {
			if err := s.audit(ctx, tx, tenantID, ev{
				Actor: actor, Action: "deployment.retry_failed", ObjectType: "deployment", ObjectID: id,
				PackageID: d.PackageID,
				Details: map[string]any{
					"deployment": d.Name,
					"retried":    retried,
					"state":      d.State,
				},
			}); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return 0, err
	}
	if retried > 0 {
		// Kick a dispatch pass so commands go out without waiting for the timer.
		go func() {
			_, _ = s.DispatchPending(context.WithoutCancel(ctx))
		}()
	}
	return retried, nil
}
