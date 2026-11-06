package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// EventPartitionInterval is how often the events partitions are topped up. The
// worker keeps EventPartitionMonthsAhead months in hand, so an hourly pass
// leaves weeks of slack if the database is unreachable for a while.
const EventPartitionInterval = time.Hour

// EventPartitionMonthsAhead is how many months past the current one always have
// a partition. An insert with no partition fails (there is deliberately no
// default partition, see 0076), so this must stay well above the largest
// future timestamp ingest accepts.
const EventPartitionMonthsAhead = 3

// RunEventPartitionMaintenance creates upcoming events partitions until ctx
// ends. It runs on EVERY role: an ingest-only replica needs the partitions to
// exist as much as the console does, and the pass takes a database advisory
// lock, so any number of replicas running it is safe -- one does the work and
// the rest skip the pass.
func RunEventPartitionMaintenance(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(EventPartitionInterval)
	defer ticker.Stop()

	eventPartitionPass(ctx, db, log, reg)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			eventPartitionPass(ctx, db, log, reg)
		}
	}
}

func eventPartitionPass(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	created, err := db.EnsureEventPartitions(ctx, EventPartitionMonthsAhead)
	reg.WorkerPass("event_partitions", err)
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("event partition maintenance failed", "err", err)
		}
		return
	}
	if created > 0 {
		reg.Counter(metrics.EventPartitionsCreated, "Monthly events partitions created.", nil, float64(created))
		log.Info("event partitions created", "count", created)
	}
}
