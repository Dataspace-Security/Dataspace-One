package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breaker"
	"github.com/dataspace-security/dssone/internal/server/logring"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// serverLogRing keeps the process's last log lines for the owner's consented
// support bundle (PRD 46). Package-level because the logger is built in main
// before run() and the console options are built deep inside run().
var serverLogRing = logring.New(logring.DefaultLines)

// runReliabilityHousekeeping removes what the control-plane reliability
// features leave behind (PRD 23-24, 46): Idempotency-Keys past their 24
// hours, finished background jobs past a week (dead letters four weeks),
// and the archives of support bundles past their seven days. It also
// republishes the circuit-breaker gauge, so a breaker nobody has called
// since it closed does not read open forever.
func runReliabilityHousekeeping(ctx context.Context, db *store.DB, reg *metrics.Registry, log *slog.Logger) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		var firstErr error
		if _, err := db.PurgeExpiredIdempotencyKeys(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
		if _, err := db.PurgeFinishedJobs(ctx, 7*24*time.Hour); err != nil && firstErr == nil {
			firstErr = err
		}
		if _, err := db.PurgeExpiredSupportBundles(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
		breaker.Default.Publish()
		reg.WorkerPass("reliability_housekeeping", firstErr)
		if firstErr != nil && ctx.Err() == nil {
			log.Warn("reliability housekeeping pass failed", "err", firstErr)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
