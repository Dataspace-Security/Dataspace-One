package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dlp/internal/server/metrics"
	"github.com/dataspace-security/dlp/internal/server/store"
)

// EscalationSweepInterval is how often the check runs. SLA windows are
// measured in hours (see store.slaDuration), so this runs far more often
// than the quarantine sweep's -- a "high" incident's four-hour SLA should
// not sit unescalated for most of an hour after it breaches.
const EscalationSweepInterval = 5 * time.Minute

// RunEscalationSweep marks overdue incidents escalated until ctx ends.
//
// Escalation is a flag, not a notification channel: nothing pages anyone
// yet (see docs/features/05-incident-response-risk.md's own Not-started
// list). What it buys today is the honest answer to "did anyone miss
// this" on the incidents list and dashboard, the same first step
// RunQuarantineSweep took for a fleet going silent -- visible before it is
// actionable.
func RunEscalationSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(EscalationSweepInterval)
	defer ticker.Stop()

	// Run once at startup rather than waiting out the first interval, so a
	// restart does not delay the signal.
	escalationSweepOnce(ctx, db, log, reg)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			escalationSweepOnce(ctx, db, log, reg)
		}
	}
}

func escalationSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	now := time.Now()

	n, err := db.EscalateOverdueIncidents(ctx, now)
	reg.WorkerPass("escalation", err)
	if err != nil {
		log.Warn("escalation sweep failed", "err", err)
		return
	}
	if n > 0 {
		// Worth a log line at info: a large number here is itself the incident.
		log.Info("incidents escalated", "count", n)
	}
}
