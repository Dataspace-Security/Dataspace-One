package compliance

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// SnapshotInterval is how often the worker looks for tenants that need one.
//
// Hourly rather than daily, so a control plane restarted at noon still records
// the day rather than skipping it. The unique constraint on (tenant, date) makes
// the extra passes free: they insert nothing.
const SnapshotInterval = time.Hour

// Snapshotter records each tenant's control status once a day.
//
// Safe on every replica. There is no lease, because the only failure mode is
// running twice and the database refuses the second write -- the same reasoning
// as event dedupe, and a simpler thing to be sure of than a lock.
type Snapshotter struct {
	db  *store.DB
	svc *Service
	now func() time.Time
	log *slog.Logger
	// metrics may be nil; see metrics.Registry.WorkerPass.
	metrics *metrics.Registry
}

func NewSnapshotter(db *store.DB, svc *Service, now func() time.Time, log *slog.Logger, reg *metrics.Registry) *Snapshotter {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Snapshotter{db: db, svc: svc, now: now, log: log, metrics: reg}
}

func (s *Snapshotter) Run(ctx context.Context, log *slog.Logger) {
	if log != nil {
		s.log = log
	}
	ticker := time.NewTicker(SnapshotInterval)
	defer ticker.Stop()

	// Once at startup as well as on the tick. A deployment that restarts every
	// afternoon would otherwise never reach the top of an hour it was running
	// for, and the gap would only be visible a year later as a hole in a trend.
	s.Pass(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.Pass(ctx)
	}
}

// Pass records today's snapshot for every tenant that lacks one.
func (s *Snapshotter) Pass(ctx context.Context) {
	today := s.Today()

	var passErr error
	defer func() { s.metrics.WorkerPass("compliance_snapshot", passErr) }()

	tenants, err := s.db.TenantsNeedingSnapshot(ctx, today)
	if err != nil {
		passErr = err
		s.log.Warn("could not list tenants needing a compliance snapshot", "err", err)
		return
	}

	for _, tenantID := range tenants {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.Take(ctx, tenantID, nil); err != nil {
			// One tenant's failure must not stop the rest. A snapshot missed is
			// a hole in a trend; a worker that gave up is every tenant's hole.
			passErr = err
			s.log.Warn("compliance snapshot failed",
				"tenant", tenantID, "date", today.Format(time.DateOnly), "err", err)
		}
	}
}

// Today is the UTC date a snapshot is filed under.
//
// UTC rather than the tenant's own zone. A snapshot is a record for an auditor
// and its date has to mean one thing across a fleet; deriving it per tenant
// would make "the 12th" ambiguous in exactly the archive where it must not be.
func (s *Snapshotter) Today() time.Time {
	n := s.now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

// Take evaluates and records one tenant, reporting whether a new row was
// written. False means the day already had one.
func (s *Snapshotter) Take(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID) (bool, error) {
	frameworks, err := s.svc.Evaluate(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("evaluate: %w", err)
	}

	document, err := json.Marshal(map[string]any{
		"frameworks":   frameworks,
		"evaluated_at": s.now().UTC(),
	})
	if err != nil {
		return false, fmt.Errorf("encode snapshot: %w", err)
	}

	total := Summary{}
	for _, fw := range frameworks {
		total.Total += fw.Summary.Total
		total.Satisfied += fw.Summary.Satisfied
		total.Gaps += fw.Summary.Gaps
		total.Manual += fw.Summary.Manual
		total.Unknown += fw.Summary.Unknown
	}

	return s.db.PutComplianceSnapshot(ctx, store.ComplianceSnapshot{
		TenantID: tenantID, TakenOn: s.Today(), CreatedBy: by, Document: document,
		Total: total.Total, Satisfied: total.Satisfied, Gaps: total.Gaps,
		Manual: total.Manual, Unknown: total.Unknown,
	})
}
