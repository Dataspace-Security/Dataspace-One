package patch

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Background sweeps, modelled on internal/server/maintenance: a single
// idempotent pass, safe to run on every replica at once. They are provided as
// Service methods and may stay uncalled in this phase (FEAT-004 wires the
// scheduler); being uncalled they cannot break the build.
//
// Cross-tenant discovery runs in db.InSystem (the deployment-wide worker, like
// the host's retention sweep), but every state change and its audit event run
// in that deployment's own db.InTenant transaction, so the per-tenant hash
// chain and RLS still apply to the mutation.

// SweepDeployments evaluates active deployments whose current ring has no
// target left in a non-terminal state, so one with nothing to do completes even
// though no agent will report on it again.
//
// The discovery query is cross-tenant and read-only (system pool); the
// re-evaluation of each one is a separate per-tenant transaction that takes the
// deployment's row lock, so two replicas running this at once cannot both drive
// the same deployment.
func (s *Service) SweepDeployments(ctx context.Context) error {
	type ref struct {
		tenantID uuid.UUID
		depID    string
	}
	var refs []ref
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.tenant_id, d.deployment_id
			from patch_deployments d
			where d.state = 'active'
			  and exists (select 1 from patch_targets t where t.deployment_id = d.deployment_id and t.ring = d.current_ring)
			  and not exists (
			    select 1 from patch_targets t
			    where t.deployment_id = d.deployment_id and t.ring = d.current_ring
			      and t.state not in ('not_applicable','exception','verified','failed')
			      and not (d.auto_advance = true and t.state = 'pending_reboot'))`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.tenantID, &r.depID); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, r := range refs {
		if err := s.db.InTenant(ctx, r.tenantID, func(ctx context.Context, tx pgx.Tx) error {
			// Row lock: one replica drives this deployment at a time.
			if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 and state = 'active' for update skip locked`, r.depID); err != nil {
				return err
			}
			return s.evaluate(ctx, tx, r.tenantID, r.depID, -1)
		}); err != nil {
			return fmt.Errorf("patch: sweep deployment %s: %w", r.depID, err)
		}
	}
	return nil
}

// SweepUnverified marks installs the agent reported done that inventory never
// confirmed within `after` as unverified (detail prefixed unverifiedDetail),
// and re-evaluates their ring: an unverified install counts as a failure for
// the auto-pause threshold. A single idempotent UPDATE per target, guarded by
// state, so running it on every replica is safe.
func (s *Service) SweepUnverified(ctx context.Context, after time.Duration) error {
	return s.sweepUnverified(ctx, nil, after)
}

// SweepUnverifiedTenant runs SweepUnverified for a single tenant (G-03).
func (s *Service) SweepUnverifiedTenant(ctx context.Context, tenantID uuid.UUID, after time.Duration) error {
	return s.sweepUnverified(ctx, &tenantID, after)
}

func (s *Service) sweepUnverified(ctx context.Context, onlyTenant *uuid.UUID, after time.Duration) error {
	if after <= 0 {
		return nil
	}
	type ref struct {
		tenantID uuid.UUID
		depID    string
	}
	cutoff := s.now().Add(-after).UTC().Format(time.RFC3339Nano)

	var refs []ref
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := `
			select distinct d.tenant_id, t.deployment_id
			from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id
			where t.state = 'installed' and t.detail not like $1 and t.updated_at < $2
			  and d.state in ('active','paused')`
		args := []any{unverifiedLike, cutoff}
		if onlyTenant != nil {
			q += ` and d.tenant_id = $3`
			args = append(args, *onlyTenant)
		}
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.tenantID, &r.depID); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, r := range refs {
		if err := s.db.InTenant(ctx, r.tenantID, func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				update patch_targets set detail = $3, updated_at = $4
				where deployment_id = $1 and state = 'installed' and detail not like $2 and updated_at < $5`,
				r.depID, unverifiedLike, unverifiedDetail, s.nowStr(), cutoff)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil // another replica got there first
			}
			return s.evaluate(ctx, tx, r.tenantID, r.depID, 0)
		}); err != nil {
			return fmt.Errorf("patch: sweep unverified %s: %w", r.depID, err)
		}
	}
	return nil
}

// LostAfterInstallWindow is how long an installed target's device may remain
// silent before the target is marked lost after install.
const LostAfterInstallWindow = 48 * time.Hour

// lostAfterInstallDetail prefixes the detail set on targets that went silent.
const lostAfterInstallDetail = "lost_after_install: "

// SweepLostAfterInstall marks targets that the agent reported installed as
// "lost after install" when the underlying device has been silent for longer
// than LostAfterInstallWindow. The discovery query is cross-tenant and
// read-only; every state change, audit event and auto-pause decision runs in
// the target's own db.InTenant transaction.
//
// It is idempotent: each target is updated only when its state is still
// 'installed' and its detail does not already start with the lost prefix,
// so running it on every replica is safe.
func (s *Service) SweepLostAfterInstall(ctx context.Context) error {
	type ref struct {
		tenantID uuid.UUID
		depID    string
		endpoint string
		detail   string
	}
	cutoff := s.now().Add(-LostAfterInstallWindow).UTC().Format(time.RFC3339Nano)

	var refs []ref
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct t.tenant_id, t.deployment_id, t.endpoint_id, t.detail
			from patch_targets t
			join patch_endpoints e on e.tenant_id = t.tenant_id and e.endpoint_id = t.endpoint_id
			where t.state = 'installed'
			  and t.detail not like $1
			  and e.last_seen < $2`, lostAfterInstallDetail+"%", cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.tenantID, &r.depID, &r.endpoint, &r.detail); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, r := range refs {
		if err := s.db.InTenant(ctx, r.tenantID, func(ctx context.Context, tx pgx.Tx) error {
			updated, err := s.markLostAfterInstall(ctx, tx, r.tenantID, r.depID, r.endpoint, r.detail)
			if err != nil {
				return err
			}
			if !updated {
				return nil
			}
			// Auto-pause if too many targets are lost in this deployment.
			_ = s.autoPauseIfThresholdExceeded(ctx, tx, r.tenantID, r.depID)
			return nil
		}); err != nil {
			return fmt.Errorf("patch: sweep lost after install %s/%s: %w", r.depID, r.endpoint, err)
		}
	}
	return nil
}

// markLostAfterInstall transitions a single installed target to
// StateLostAfterInstall inside the caller's per-tenant transaction. It
// returns (true, nil) when the row was updated, (false, nil) when another
// replica got there first, and (false, err) on failure.
func (s *Service) markLostAfterInstall(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, depID, endpointID, oldDetail string) (bool, error) {
	newDetail := lostAfterInstallDetail + oldDetail
	tag, err := tx.Exec(ctx, `
		update patch_targets
		set state = $1, detail = $2, updated_at = $3
		where deployment_id = $4 and endpoint_id = $5 and state = 'installed'
		  and detail not like $6`,
		StateLostAfterInstall, newDetail, s.nowStr(), depID, endpointID, lostAfterInstallDetail+"%")
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil // another replica got there first
	}
	endpointUUID, parseErr := uuid.Parse(endpointID)
	if parseErr != nil {
		endpointUUID = uuid.Nil
	}
	if s.notify != nil && endpointUUID != uuid.Nil {
		s.notify(tenantID, endpointUUID)
	}
	if s.onLost != nil {
		s.onLost(ctx, tenantID, endpointID, depID, newDetail)
	}
	if err := s.audit(ctx, tx, tenantID, ev{
		Actor:      "system:scheduler",
		Action:     "target.lost_after_install",
		ObjectType: "deployment",
		ObjectID:   depID,
		Failure:    true,
		Details: map[string]any{
			"endpoint_id": endpointID,
			"detail":      newDetail,
			"alert":       "lost_after_install",
		},
	}); err != nil {
		return false, err
	}
	return true, nil
}

// autoPauseIfThresholdExceeded pauses the deployment when lost-after-install
// targets exceed MaxFailurePct of the current ring's targets. It does nothing
// if the deployment is no longer active or already paused.
func (s *Service) autoPauseIfThresholdExceeded(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, depID string) error {
	d, err := getDeployment(ctx, tx, depID)
	if err != nil || d.State != "active" || len(d.Rings) == 0 {
		return nil
	}
	ring := d.CurrentRing
	if ring < 0 || ring >= len(d.Rings) {
		return nil
	}
	c, err := ringCountsFor(ctx, tx, d, ring)
	if err != nil {
		return err
	}
	considered := c.total - c.skipped
	if considered <= 0 {
		return nil
	}
	bad := c.lost + c.exhausted + c.unhealthy + c.unverified
	if bad*100 > d.MaxFailurePct*considered {
		return s.autoPause(ctx, tx, tenantID, d, fmt.Sprintf(
			"auto-pause: %d/%d endpoints lost after install in ring %q (threshold %d%%)",
			c.lost, considered, d.Rings[ring].Name, d.MaxFailurePct))
	}
	return nil
}
