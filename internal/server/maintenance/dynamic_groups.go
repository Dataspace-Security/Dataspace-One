package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// DynamicGroupSweepInterval is how often every tenant's dynamic device
// groups are re-evaluated (0571). Facts that change without a request the
// server can hook -- a device going quiet, a coverage gap opening, a
// version reported in a heartbeat -- are caught here; a tag change, a
// software report and a rule edit re-evaluate at once.
const DynamicGroupSweepInterval = 10 * time.Minute

// RunDynamicGroupSweep re-evaluates dynamic groups until ctx ends. Safe on
// every replica: evaluation is idempotent (the same facts give the same
// group), and each device's move is one row update.
func RunDynamicGroupSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(DynamicGroupSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		DynamicGroupSweepOnce(ctx, db, log, reg)
	}
}

// DynamicGroupSweepOnce is one pass over every tenant with dynamic groups.
func DynamicGroupSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	tenants, err := db.TenantsWithDynamicGroups(ctx)
	if err != nil {
		reg.WorkerPass("dynamic_groups", err)
		return
	}
	var firstErr error
	for _, t := range tenants {
		moves, err := db.EvaluateDynamicGroups(ctx, t, nil, time.Now().UTC())
		if err != nil {
			log.Warn("dynamic groups", "tenant", t, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(moves) > 0 {
			log.Info("dynamic groups re-evaluated", "tenant", t, "devices_moved", len(moves))
		}
	}
	reg.WorkerPass("dynamic_groups", firstErr)
}
