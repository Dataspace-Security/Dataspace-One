package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// InstanceSweepInterval is how often stale VDI desktops and cloud instances
// are retired (PRD 32). Hourly: the threshold is days.
const InstanceSweepInterval = time.Hour

// instanceSweepBatch bounds one tenant's retirements per pass, so a pool
// that vanished at once is retired over a few passes, not in one long hold.
const instanceSweepBatch = 500

// RunInstanceSweep retires VDI and cloud devices silent past the tenant's
// instance_stale_days, until ctx ends. A destroyed VM or a reset desktop
// never says goodbye; left alone they would fill the device list and the
// licence. Safe on every replica: retiring twice is a no-op.
func RunInstanceSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(InstanceSweepInterval)
	defer t.Stop()
	for {
		instanceSweepOnce(ctx, db, log, reg, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func instanceSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, now time.Time) {
	tenants, err := db.TenantsWithLiveDevices(ctx)
	if err != nil {
		reg.WorkerPass("instances", err)
		return
	}
	var firstErr error
	for _, t := range tenants {
		n, err := SweepTenantInstances(ctx, db, t, now)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if n > 0 {
			log.Info("retired stale VDI and cloud instances", "tenant", t, "count", n)
		}
	}
	reg.WorkerPass("instances", firstErr)
}

// SweepTenantInstances retires one tenant's stale instances and returns how
// many. Exported for tests, which drive it with their own clock.
func SweepTenantInstances(ctx context.Context, db *store.DB, tenantID uuid.UUID, now time.Time) (int, error) {
	days, err := db.InstanceStaleDays(ctx, tenantID)
	if err != nil || days <= 0 {
		return 0, err
	}
	ids, err := db.StaleInstances(ctx, tenantID, now.Add(-time.Duration(days)*24*time.Hour), instanceSweepBatch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if err := db.RetireStaleInstance(ctx, tenantID, id, days); err != nil {
			if errors.Is(err, store.ErrDeviceNotFound) {
				continue // retired meanwhile
			}
			return n, err
		}
		n++
		detail, _ := json.Marshal(map[string]any{"silent_days": days})
		_, _ = db.AppendAudit(ctx, store.AuditEntry{TenantID: tenantID, OccurredAt: now,
			Action: "device.retire_stale_instance", TargetType: "device", TargetID: id.String(), Detail: detail})
	}
	return n, nil
}
