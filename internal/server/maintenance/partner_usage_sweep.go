package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// PartnerUsageInterval is how often partner customers' usage is read
// (PRD 45). Hourly, though the unit is a day: each reading keeps the day's
// peak, so a server that restarts, or a fleet that grows in the afternoon,
// is still counted, and a missed hour costs nothing.
const PartnerUsageInterval = time.Hour

// RunPartnerUsageSweep meters every active partner-customer link until ctx
// ends. Safe on every replica: a reading only ever raises the day's figure.
func RunPartnerUsageSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(PartnerUsageInterval)
	defer t.Stop()
	for {
		n, err := db.RecordPartnerUsage(ctx, time.Now())
		reg.WorkerPass("partner_usage", err)
		if err != nil {
			log.Warn("partner usage: metering failed", "err", err)
		} else if n > 0 {
			log.Debug("partner usage: metered", "customers", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunDeadLetterPurge removes refused events past their 30 days, daily,
// until ctx ends.
func RunDeadLetterPurge(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		n, err := db.PurgeDeadLetters(ctx, time.Now())
		reg.WorkerPass("dead_letters", err)
		if n > 0 {
			log.Info("dead letters past retention removed", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
