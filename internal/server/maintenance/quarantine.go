// Package maintenance holds the background sweeps the control plane runs.
package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// StaleAfter is how long a device may go unseen before it is quarantined.
//
// Sixty days, matching docs/AGENT_PROTOCOL.md §1. Device certificates last
// thirty days and renew at half life, so a device that has been silent for sixty
// has missed roughly four renewal windows -- long past the point where this is
// a holiday and not a problem.
const StaleAfter = 60 * 24 * time.Hour

// SweepInterval is how often the check runs. The window is measured in months;
// checking hourly is already far more often than the signal changes.
const SweepInterval = time.Hour

// QuarantineReason is recorded on the device so the console can explain itself.
const QuarantineReason = "no contact for 60 days"

// RunQuarantineSweep flags silent devices until ctx ends.
//
// Quarantine is an alert, not an enforcement action: the device keeps whatever
// policy it last received, and its certificate keeps working until it expires.
// What changes is that the device stops being invisible. A fleet going quiet --
// a rollout that broke the agent, a site that lost egress, machines
// decommissioned without being retired -- otherwise shows up only as devices
// gradually missing from reports nobody reads.
//
// hooks is nil-safe, like the escalation sweep's mailer: a deployment with
// no webhook service still quarantines, it just tells nobody outside.
func RunQuarantineSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, hooks *webhooks.Service) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()

	// Run once at startup rather than waiting out the first interval, so a
	// restart does not delay the signal by an hour.
	sweepOnce(ctx, db, log, reg, hooks)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepOnce(ctx, db, log, reg, hooks)
		}
	}
}

func sweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, hooks *webhooks.Service) {
	cutoff := time.Now().Add(-StaleAfter)

	quarantined, err := db.QuarantineStaleDevicesReturning(ctx, cutoff, QuarantineReason)
	reg.WorkerPass("quarantine", err)
	if err != nil {
		log.Warn("quarantine sweep failed", "err", err)
		return
	}
	if len(quarantined) > 0 {
		// Worth a log line at info: a large number here is itself the incident.
		log.Info("devices quarantined", "count", len(quarantined), "unseen_since", cutoff)
	}

	// One notice per device. The hostname is the one piece of a device an
	// on-call person can act on; nothing about what it was doing is here.
	for _, d := range quarantined {
		notice := map[string]any{
			"device_id": d.ID.String(), "hostname": d.Hostname,
			"reason": QuarantineReason, "link": hooks.Link("/devices"),
		}
		if d.LastSeenAt != nil {
			notice["last_seen_at"] = d.LastSeenAt.UTC().Format(time.RFC3339)
		}
		hooks.Emit(ctx, d.TenantID, webhooks.EventDeviceOffline, notice)
	}
}
