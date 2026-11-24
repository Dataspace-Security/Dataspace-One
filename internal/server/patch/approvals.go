package patch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Two-person rule for deployments (ported from
// internal/patch/store/deploy_approval.go): CreateDeployment leaves a
// deployment in pending_approval with no targets; ApproveDeployment records
// approvals from people other than the creator, one per person, and the one
// that reaches the required count activates it (fixing the approved scope and
// creating targets). RejectDeployment ends it (state rejected, final).
//
// Deferred to the auth phase: the fresh-credential check (an approval from an
// account whose credentials were just set raised a "check this is a real,
// separate person" alert). It reads local_users.cred_set_by/at, and local
// users / MFA are not part of this phase. The two-person rule itself -- a
// distinct approver who is not the creator -- is fully in force here.

func (s *Service) fillApprovals(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	rows, err := tx.Query(ctx, `select approver, reason, at from patch_deployment_approvals where deployment_id = $1 order by at, approver`, d.DeploymentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	d.Approvals = []Approval{}
	for rows.Next() {
		var a Approval
		var at time.Time // patch_deployment_approvals.at is timestamptz, not the text-timestamp the other patch_* columns use
		if err := rows.Scan(&a.By, &a.Reason, &at); err != nil {
			return err
		}
		a.At = at.UTC().Format(time.RFC3339Nano)
		d.Approvals = append(d.Approvals, a)
	}
	return rows.Err()
}

func othersMustApprove(n int) string {
	if n <= 1 {
		return "another person must approve it"
	}
	return fmt.Sprintf("%d other people must approve it", n)
}

// pendingFor loads a deployment that must be waiting for approval and checks
// that actor may decide on it (not the creator).
func (s *Service) pendingFor(ctx context.Context, tx pgx.Tx, actor, id, verb string) (Deployment, error) {
	d, err := s.getDeploymentCounted(ctx, tx, id)
	if err != nil {
		return d, err
	}
	if d.State != "pending_approval" {
		return d, errf(ErrConflict, "deployment %s is %s; only a deployment waiting for approval can be %s", id, d.State, verb)
	}
	if actor == d.CreatedBy {
		return d, errf(ErrConflict, "you created this deployment; %s", othersMustApprove(d.ApprovalsRequired))
	}
	return d, nil
}

// ApproveDeployment records actor's approval. The approval that reaches
// approvals_required activates the deployment.
func (s *Service) ApproveDeployment(ctx context.Context, tenantID uuid.UUID, actor, id, reason string) (Deployment, error) {
	if err := requireReason(reason); err != nil {
		return Deployment{}, err
	}
	var out Deployment
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Lock the deployment row so two approvers cannot both see the count
		// one short and both activate.
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id); err != nil {
			return err
		}
		d, err := s.pendingFor(ctx, tx, actor, id, "approved")
		if err != nil {
			return err
		}
		for _, a := range d.Approvals {
			if a.By == actor {
				return errf(ErrConflict, "you already approved this deployment; another person must approve it")
			}
		}
		scope, err := scopeCandidates(ctx, tx, d)
		if err != nil {
			return err
		}
		now := s.nowStr()
		if _, err := tx.Exec(ctx, `
			insert into patch_deployment_approvals (tenant_id, deployment_id, approver, reason, at)
			values ($1, $2, $3, $4, now())`, tenantID, id, actor, reason); err != nil {
			return err
		}
		have, need := len(d.Approvals)+1, d.ApprovalsRequired
		if need < 1 {
			need = 1
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.approved", ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
			Details: map[string]any{"reason": reason, "approvals": have, "approvals_required": need, "operation": d.Operation, "endpoints_in_scope": len(scope)}}); err != nil {
			return err
		}
		if have < need {
			if _, err := tx.Exec(ctx, `update patch_deployments set state_reason = $2, updated_at = $3 where deployment_id = $1`, id, awaitingReason(have, need), now); err != nil {
				return err
			}
		} else if err := s.activateDeployment(ctx, tx, tenantID, d, append(d.Approvals, Approval{By: actor, Reason: reason, At: now})); err != nil {
			return err
		}
		out, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	})
	return out, err
}

// activateDeployment starts an approved deployment: state active, approved
// scope fixed, targets created and evaluated.
func (s *Service) activateDeployment(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, approvals []Approval) error {
	p, err := getPackage(ctx, tx, d.PackageID)
	if err != nil {
		return err
	}
	if d.Operation == "rollback" && p.State != "approved" && p.State != "revoked" || d.Operation != "rollback" && p.State != "approved" {
		return errf(ErrConflict, "package %s is %s now; this deployment can no longer start (cancel it)", d.PackageID, p.State)
	}
	names := make([]string, 0, len(approvals))
	for _, a := range approvals {
		names = append(names, strings.TrimPrefix(a.By, "user:"))
	}
	now := s.nowStr()
	reason := "approved by " + strings.Join(names, " and ")
	if _, err := tx.Exec(ctx, `
		update patch_deployments set state = 'active', state_reason = $2, activated_at = $3, updated_at = $3,
			ring_entered_at = $3
		where deployment_id = $1`, d.DeploymentID, reason, now); err != nil {
		return err
	}
	scope, err := s.fixScope(ctx, tx, tenantID, d)
	if err != nil {
		return err
	}
	if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.activated", ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"approved_by": names, "created_by": d.CreatedBy, "operation": d.Operation, "approved_endpoints": scope, "alert_resolved": "deployment_awaiting_approval"}}); err != nil {
		return err
	}
	d.State = "active"
	if err := s.ensureTargetsForDeployment(ctx, tx, tenantID, d.DeploymentID); err != nil {
		return err
	}
	// Every target may already be terminal (inventory already shows the
	// package), so completion is evaluated now and not only on agent reports.
	return s.evaluate(ctx, tx, tenantID, d.DeploymentID, -1)
}

// RejectDeployment ends a deployment waiting for approval (state rejected).
func (s *Service) RejectDeployment(ctx context.Context, tenantID uuid.UUID, actor, id, reason string) (Deployment, error) {
	if err := requireReason(reason); err != nil {
		return Deployment{}, err
	}
	var out Deployment
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id); err != nil {
			return err
		}
		d, err := s.pendingFor(ctx, tx, actor, id, "rejected")
		if err != nil {
			return err
		}
		now := s.nowStr()
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = 'rejected', state_reason = $2, rejected_by = $3, rejected_at = $4, updated_at = $4
			where deployment_id = $1`, id, reason, actor, now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.rejected", ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
			Details: map[string]any{"reason": reason, "approvals_before": len(d.Approvals), "operation": d.Operation}}); err != nil {
			return err
		}
		out, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	})
	return out, err
}

// ApplyDeploymentApprovalPolicy brings deployments waiting for approval into
// line with the configured count (also when it was lowered after they were
// created); one that already has enough approvals starts now. System-scoped
// across the deployment is not needed: it runs per tenant.
func (s *Service) ApplyDeploymentApprovalPolicy(ctx context.Context, tenantID uuid.UUID) error {
	need := s.policy.RequiredDeploymentApprovals()
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select deployment_id from patch_deployments where state = 'pending_approval' and approvals_required > $1`, need)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.Exec(ctx, `update patch_deployments set approvals_required = $2 where deployment_id = $1`, id, need); err != nil {
				return err
			}
			d, err := s.getDeploymentCounted(ctx, tx, id)
			if err != nil {
				return err
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.approvals_policy", ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
				Details: map[string]any{"approvals": len(d.Approvals), "approvals_required": need}}); err != nil {
				return err
			}
			if len(d.Approvals) < need {
				if _, err := tx.Exec(ctx, `update patch_deployments set state_reason = $2 where deployment_id = $1`, id, awaitingReason(len(d.Approvals), need)); err != nil {
					return err
				}
				continue
			}
			if err := s.activateDeployment(ctx, tx, tenantID, d, d.Approvals); err != nil {
				if noRows(err) {
					continue
				}
				// The package changed state since: leave it waiting (it can be cancelled).
				return err
			}
		}
		return nil
	})
}
