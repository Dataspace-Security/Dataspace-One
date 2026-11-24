package patch

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The automation loop: what runs without anyone clicking.
//
// Each pass, under one advisory lock so exactly one replica does it:
//
//  1. auto-approve rules, tenant by tenant (rules.go);
//  2. the promoter: active deployments with a promotion gate widen when their
//     ring has soaked and enough of it installed, or auto-pause when too much
//     of it failed (fleetrings.go);
//  3. the two sweeps the spec asked to be wired (sweep.go): deployments whose
//     ring has nothing left to wait for are re-evaluated, and installs the
//     agent reported that inventory never confirmed within UnverifiedAfter
//     count as failures.
//
// It is the patch plane's own loop, separate from the DLP loops, and like the
// dispatcher it is fail-safe: a failed step is logged and the next pass tries
// again; a panic is recovered here.

// automationLockKey is the ASCII of "PATCHAUT".
const automationLockKey int64 = 0x5041544348415554

// AutomationInterval is how often the loop runs.
const AutomationInterval = time.Minute

// UnverifiedAfter is how long an install the agent reported may wait for an
// inventory that shows it before it counts as a failure (spec §9.3).
const UnverifiedAfter = 24 * time.Hour

// RunAutomation runs the automation pass every interval until ctx ends.
func (s *Service) RunAutomation(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = AutomationInterval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.AutomationPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// AutomationPass runs one pass. Exported for tests and for a one-off run.
func (s *Service) AutomationPass(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("patch automation panic", "panic", r)
		}
	}()
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `select pg_try_advisory_xact_lock($1)`, automationLockKey).Scan(&got); err != nil {
			return err
		}
		if !got {
			return nil // another replica has this pass
		}
		tenants, err := ruleTenants(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range tenants {
			if _, err := s.ApplyRules(ctx, t); err != nil {
				slog.Warn("patch auto-approve rules failed", "tenant", t, "err", err)
			}
		}
		if err := s.PromoteDeployments(ctx); err != nil {
			slog.Warn("patch promoter failed", "err", err)
		}
		if err := s.SweepUnverified(ctx, UnverifiedAfter); err != nil {
			slog.Warn("patch unverified sweep failed", "err", err)
		}
		if err := s.SweepDeployments(ctx); err != nil {
			slog.Warn("patch deployment sweep failed", "err", err)
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		slog.Warn("patch automation pass failed", "err", err)
	}
}

// ruleTenants lists tenants with an enabled auto-approve rule.
func ruleTenants(ctx context.Context, tx pgx.Tx) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `select distinct tenant_id from patch_auto_approve_rules where enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
