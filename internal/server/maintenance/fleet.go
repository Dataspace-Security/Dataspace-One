package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// GaugeInterval is how often the deployment-wide fleet gauges are refreshed.
//
// A minute. Agents heartbeat every thirty seconds, so the underlying numbers
// cannot move faster than that, and a Prometheus scrape is typically fifteen to
// sixty seconds -- refreshing more often would have the database doing work
// nobody reads. Refreshing much less often would hand an operator a spool depth
// that is mostly a memory.
const GaugeInterval = time.Minute

// RunFleetGauges publishes what the fleet is holding, until ctx ends.
//
// The gap this closes: the control plane has counted events the endpoints
// *discarded* since the spool work -- dssone_endpoint_events_dropped_total -- and
// has never published what they are still holding. Those are different
// questions with different answers. Dropped is data that is gone, and by the
// time the counter moves the only thing left to do is explain it. Queued is
// data that still exists on a disk somewhere, and it rises first.
//
// Per device, the console has shown both since the spool work. Deployment-wide,
// where the operator of a multi-tenant service actually watches from, there was
// nothing: no series to alert on, no dashboard to put it on, and no way to see
// a site that lost egress this morning until its endpoints started overwriting
// their own telemetry.
func RunFleetGauges(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(GaugeInterval)
	defer ticker.Stop()

	// Published once before the first tick. A restart otherwise leaves every one
	// of these series absent for a minute, and an absent series and a healthy
	// one are indistinguishable to most alerting rules -- the mistake this
	// package's metrics have been bitten by before.
	publishFleetGauges(ctx, db, log, reg)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			publishFleetGauges(ctx, db, log, reg)
		}
	}
}

func publishFleetGauges(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	spool, err := db.FleetSpoolDepth(ctx)
	reg.WorkerPass("fleet_spool", err)
	if err != nil {
		// Deliberately no gauge written on failure. Publishing zero because the
		// query failed would report an idle, healthy fleet -- the single most
		// misleading thing this code could do -- and publishing a stale value is
		// what leaving the gauge alone already does. The failure itself is
		// visible as dssone_worker_errors_total{worker="fleet_spool"}, which is the
		// series that should be alerted on for exactly this.
		log.Warn("fleet spool gauges not refreshed", "err", err)
	} else {
		reg.Gauge(metrics.FleetDevices,
			"Endpoints the control plane is in contact with, across the deployment.",
			nil, float64(spool.Devices))
		reg.Gauge(metrics.SpoolEvents,
			"Events held undelivered on endpoint disks, across the deployment.",
			nil, float64(spool.Queued))
		reg.Gauge(metrics.SpoolEventsMax,
			"The deepest single endpoint spool in the deployment.",
			nil, float64(spool.Deepest))
	}

	backlog, err := db.FleetSIEMBacklog(ctx)
	reg.WorkerPass("fleet_siem", err)
	if err != nil {
		log.Warn("fleet SIEM gauges not refreshed", "err", err)
		return
	}
	reg.Gauge(metrics.SIEMDestinations,
		"Enabled SIEM destinations across the deployment.",
		nil, float64(backlog.Destinations))
	reg.Gauge(metrics.SIEMBacklogSeconds,
		"Age of the oldest un-forwarded event across every enabled destination.",
		nil, backlog.Worst.Seconds())
}
