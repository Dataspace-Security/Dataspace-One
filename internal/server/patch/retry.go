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
		// Re-assign failed targets.
		res, err := tx.Exec(ctx, `update patch_targets
			set state = 'assigned', attempts = 0, detail = '', exit_code = 0,
			    assigned_at = $1, updated_at = $1
			where deployment_id = $2 and state = 'failed'`,
			now, d.DeploymentID)
		if err != nil {
			return err
		}
		retried = int(res.RowsAffected())

		if retried > 0 {
			// Audit the batch retry.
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
	return retried, nil
}
