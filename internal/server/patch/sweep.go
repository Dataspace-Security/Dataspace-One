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
		rows, err := tx.Query(ctx, `
			select distinct d.tenant_id, t.deployment_id
			from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id
			where t.state = 'installed' and t.detail not like $1 and t.updated_at < $2
			  and d.state in ('active','paused')`, unverifiedLike, cutoff)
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
