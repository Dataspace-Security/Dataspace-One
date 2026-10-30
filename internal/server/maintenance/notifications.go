package maintenance

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
)

// NotificationTickInterval is how often queued email and the weekly
// summary are checked. Five minutes bounds how late a quiet-hours digest
// or a Monday 08:00 summary can be; the hourly and daily digests measure
// their own intervals from the oldest row, so this is latency, not period.
const NotificationTickInterval = 5 * time.Minute

// RunNotificationTicks delivers queued notification email and emits the
// weekly summary until ctx ends. Safe on every replica: every write it
// causes is idempotent -- a row is marked emailed once, and the weekly
// summary checks for its own earlier row before emitting.
//
// notifier is nil-safe, the same "not configured" convention every other
// optional service here follows; a nil one makes this loop a no-op that
// still records its worker pass, so a dashboard sees it running.
func RunNotificationTicks(ctx context.Context, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(NotificationTickInterval)
	defer ticker.Stop()

	notificationTickOnce(ctx, notifier, log, reg)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			notificationTickOnce(ctx, notifier, log, reg)
		}
	}
}

func notificationTickOnce(ctx context.Context, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	err := errors.Join(notifier.DeliverPending(ctx), notifier.WeeklySummaries(ctx))
	reg.WorkerPass("notifications", err)
	if err != nil {
		log.Warn("notification tick failed", "err", err)
	}
}
