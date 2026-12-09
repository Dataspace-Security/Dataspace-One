package maintenance

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/insider"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/remediation"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// DLPFollowUpInterval is how often the DLP follow-up sweep runs: device
// answers to remediation commands are applied, owners past their deadline
// are escalated, and the insider-risk detectors run over today's events.
const DLPFollowUpInterval = 15 * time.Minute

// RunDLPFollowUpSweep runs the sweep until ctx ends. Every step is safe on
// every replica: answers are applied idempotently, escalation claims each
// task with an update, and a detection is an upsert on (detector, person,
// day) whose notice goes out only for a new row.
//
// Rule 23: the detector step writes review rows and tells administrators
// there is something to look at. It does nothing to any person.
func RunDLPFollowUpSweep(ctx context.Context, db *store.DB, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(DLPFollowUpInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		reg.WorkerPass("dlp_followup", DLPFollowUpOnce(ctx, db, notifier, log, time.Now()))
	}
}

// DLPFollowUpOnce is one pass, for tests and the loop.
func DLPFollowUpOnce(ctx context.Context, db *store.DB, notifier *notify.Service, log *slog.Logger, now time.Time) error {
	svc := remediation.New(db, remediation.Options{Notify: notifier, Log: log, Now: func() time.Time { return now }})
	var errs []error

	open, err := db.TenantsWithOpenRemediation(ctx)
	errs = append(errs, err)
	for _, t := range open {
		errs = append(errs, svc.Reconcile(ctx, t))
	}
	overdue, err := db.TenantsWithOverdueCleanup(ctx, now)
	errs = append(errs, err)
	for _, t := range overdue {
		n, err := svc.EscalateOverdue(ctx, t)
		if n > 0 {
			log.Info("clean-up tasks escalated", "tenant", t, "tasks", n)
		}
		errs = append(errs, err)
	}
	active, err := db.TenantsWithRecentEvents(ctx, now.Add(-DLPFollowUpInterval*2))
	errs = append(errs, err)
	for _, t := range active {
		_, err := insider.Detect(ctx, db, notifier, t, now)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
