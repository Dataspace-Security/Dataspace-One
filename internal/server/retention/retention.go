// Package retention deletes data that has outlived the tenant's retention
// policy.
//
// # Why this is a feature and not housekeeping
//
// A DLP product accumulates a record of every sensitive thing every employee
// touched. Held forever, that is a more attractive target than most of what it
// was bought to protect, and DPDP's storage limitation applies to the processor
// exactly as it applies to the customer. docs/DATA_MODEL.md §5 has said so since
// the first draft and described a scheduled job; until this package existed the
// job did not, and the only thing enforcing retention was a compliance probe
// that measured how far past the ceiling we had drifted.
//
// # What it deletes, and what it deliberately cannot
//
//	Events           dropped by partition where possible, otherwise deleted at
//	                 EventDays, oldest first, in batches
//	Match evidence   nulled at EvidenceDays, leaving the event row intact
//	Incidents        deleted at IncidentDays, taking their notes by cascade
//	                 (resolved ones only)
//	Sessions         deleted once expired, which had a store method and no caller
//
// None of it while the tenant has a legal hold in force, and never an event,
// its evidence or the employee report on it while the event is behind an open
// incident. The rule is in the SQL of each purge (store/retention.go, "What no
// purge may take"), so the sweeper cannot forget it; the partition drop keeps
// any partition holding such an event, and the log-lake sweep is skipped for
// a held tenant.
//
// Two things named in DATA_MODEL §5 are not swept here, and neither omission is
// an oversight:
//
//   - The audit log. `revoke update, delete on audit_log from dlp_system` in
//     0002_rls.sql means no application role can delete a row, deliberately, and
//     no sweep is going to be the exception that proves a hash chain wrong. Its
//     seven years are enforced by never deleting rather than by deleting on
//     time, which is the safe direction to be wrong in and should be read as a
//     floor rather than a ceiling. Trimming a chain is a design problem -- the
//     surviving prefix has to be re-anchored or verification fails for every row
//     after the cut -- and it is not solved by adding a delete here.
//
//   - Quarantined files. There is no server-side quarantine store to sweep. The
//     row in DATA_MODEL §5 describes the endpoint feature that ADR-0004 defers,
//     and building retention for a store that does not exist would leave a
//     convincing-looking function nobody could ever have run.
//
// # Events: partitions first, rows second
//
// The events table is partitioned by month. A partition is droppable when no row
// in it is still inside its own tenant's (plan-capped) window; an unknown tenant
// counts as keep, so a tenant missing from the snapshot never loses data. A drop
// is one DDL statement instead of millions of row deletes and returns the disk
// at once. Partitions that still hold live rows for some tenant are left alone
// and their expired rows are deleted row-wise by Tenant, as before. The current
// and future months are never dropped. Every drop is audited in each affected
// tenant's chain, because their data left.
//
// # Concurrency
//
// Safe on every replica with no lease. Deleting a row that another replica has
// already deleted is not an error, and the batch selection takes its rows with
// `for update skip locked`, so two sweepers take disjoint work and both make
// progress. Same reasoning as event dedupe: settle it in the database rather
// than with a lock somebody has to remember to release.
package retention

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Defaults are the shipped retention windows, in days, matching the table in
// docs/DATA_MODEL.md §5.
//
// Here rather than as column defaults in the migration: a default is a product
// decision that the console displays and the documentation states, and the
// floors that stop a bad value are check constraints. Two homes for one number
// is how the two stop agreeing. See the header of 0017_retention.sql.
var Defaults = store.RetentionSettings{
	EventDays: 400,
	// A year: the product owner's requirement is every activity and its
	// evidence for one year (docs/design/ACTIVITY_LOG.md). Still within
	// EventDays, which evidence cannot outlive.
	EvidenceDays: 365,
	IncidentDays: 7 * 365,
	// The one default that is also a column default (0077): a NOT NULL add
	// needs a value for existing rows. Taken from the store's constant so Go
	// has a single home for it, and tested against the database.
	LakeDays: store.DefaultLakeDays,
	// The activity-log archive (0641), a year by default.
	ActivityDays: store.DefaultActivityDays,
	Default:      true,
}

// Floors and ceilings, mirroring the check constraints in 0017_retention.sql.
//
// Duplicated on purpose, and the duplication is tested against the database in
// TestFloorsMatchTheDatabase. The database is the thing that actually holds the
// line; these exist so the API can refuse a bad value with a sentence a person
// can act on, instead of surfacing a constraint violation.
const (
	MinEventDays    = 30
	MinEvidenceDays = 1
	MinIncidentDays = 30
	MinLakeDays     = 30
	MinActivityDays = 30
	MaxDays         = 3650
)

// SweepInterval is how often the worker runs.
//
// Six-hourly rather than daily. Retention is measured in months, so the interval
// is not about precision -- it is about a control plane that gets restarted more
// often than it runs, which is how a daily job silently never happens. Four
// chances a day means a deployment window has to be unusually unlucky.
const SweepInterval = 6 * time.Hour

// Batch is how many rows one statement deletes. Big enough that a million-row
// backlog does not take a thousand round trips; small enough that the
// transaction holds locks for a few milliseconds rather than a few minutes.
const Batch = 5_000

// MaxPerTenantPerClass caps one tenant's deletions per class per pass.
//
// Without it, one tenant that has just shortened its window from two years to
// thirty days would hold the sweep for as long as it takes to delete two years
// of events, and every other tenant would wait. With it the backlog drains over
// successive passes and nobody is starved. A tenant at the cap is logged, so
// "retention is behind" is visible rather than inferred.
const MaxPerTenantPerClass = 200_000

// Sweeper enforces retention across every tenant.
type Sweeper struct {
	db  *store.DB
	now func() time.Time
	log *slog.Logger
	// metrics may be nil. A worker that silently stops is the failure this
	// codebase has already shipped twice, so each pass reports that it happened.
	metrics *metrics.Registry

	// planCap, when set, is the most days of events and evidence a tenant's
	// plan keeps, 0 for no cap. Nil applies none (the private edition).
	planCap func(context.Context, uuid.UUID) int

	// lake, when set, sweeps one tenant's log-lake objects with that tenant's
	// effective (plan-capped) settings. Nil when the lake is disabled. A func
	// rather than an import of the lake package keeps the dependency pointing
	// one way: the lake never needs to know about retention.
	lake func(context.Context, uuid.UUID, store.RetentionSettings) error
	// activity, when set, sweeps one tenant's activity-log archive with its
	// effective settings (internal/server/activity.Sweeper.Tenant). Nil when
	// the archive is switched off.
	activity func(context.Context, uuid.UUID, store.RetentionSettings) error
}

// WithActivity makes each pass also sweep the tenant's archived activity
// older than settings.ActivityDays.
func (s *Sweeper) WithActivity(sweep func(context.Context, uuid.UUID, store.RetentionSettings) error) *Sweeper {
	s.activity = sweep
	return s
}

// WithLake makes each pass also sweep the tenant's log-lake objects older than
// settings.LakeDays. See internal/server/lake.Sweeper.Tenant.
func (s *Sweeper) WithLake(sweep func(context.Context, uuid.UUID, store.RetentionSettings) error) *Sweeper {
	s.lake = sweep
	return s
}

// WithPlanCap makes each pass shorten a tenant's event and evidence windows
// to what its plan keeps. See CapToPlan for what is and is not cut.
func (s *Sweeper) WithPlanCap(capDays func(context.Context, uuid.UUID) int) *Sweeper {
	s.planCap = capDays
	return s
}

// CapToPlan shortens the event and evidence windows to capDays (0: no cap).
//
// The log-lake window is cut too: the lake is a second copy of the raw event
// stream, so a plan that keeps 30 days of events must not quietly keep a year
// of the same events in the object store.
//
// Incidents are never cut. They are the record of what happened -- what an
// auditor or a regulator asks for years later -- and a plan change is not a
// decision to destroy it; the board's "30-day retention" is about the raw
// event stream.
func CapToPlan(s store.RetentionSettings, capDays int) store.RetentionSettings {
	if capDays <= 0 {
		return s
	}
	s.EventDays = min(s.EventDays, capDays)
	s.EvidenceDays = min(s.EvidenceDays, capDays)
	s.LakeDays = min(s.LakeDays, capDays)
	s.ActivityDays = min(s.ActivityDays, capDays)
	return s
}

func NewSweeper(db *store.DB, now func() time.Time, log *slog.Logger, reg *metrics.Registry) *Sweeper {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Sweeper{db: db, now: now, log: log, metrics: reg}
}

// Report is what one tenant's pass deleted.
type Report struct {
	TenantID uuid.UUID `json:"-"`

	Events int64 `json:"events"`
	// Checkins is device check-in rows past the same window as events.
	Checkins  int64 `json:"checkins,omitempty"`
	Evidence  int64 `json:"evidence"`
	Incidents int64 `json:"incidents"`
	// ArchivedEvents is rows of events_archive this pass took out after their
	// protection lapsed -- the hold released, the case resolved. They were
	// moved there by an archiving partition drop (0133), and expire exactly
	// like the rows they were copied out of.
	ArchivedEvents int64 `json:"archived_events,omitempty"`
	// EmployeeReports is the employees' "this was wrong" reports that
	// expired with their events (gaps-p8: the deletion log counts them).
	EmployeeReports int64 `json:"employee_reports,omitempty"`
	// Held is the scope of the legal hold in force during the pass
	// ("workspace", "scoped") or empty.
	Held string `json:"held,omitempty"`

	// Capped names the classes that hit MaxPerTenantPerClass and so have more
	// to delete on the next pass.
	Capped []string `json:"capped,omitempty"`

	Settings store.RetentionSettings `json:"settings"`
}

// Deleted reports whether the pass removed anything at all.
func (r Report) Deleted() bool {
	return r.Events+r.Evidence+r.Incidents+r.ArchivedEvents+r.Checkins > 0
}

// SettingsFor returns a tenant's retention, falling back to Defaults.
//
// A tenant that has never chosen gets the shipped windows and is told so, rather
// than being shown zeros or a blank form. Retention that applies only once
// somebody has visited a settings page is retention that does not apply.
func SettingsFor(stored map[uuid.UUID]store.RetentionSettings, tenantID uuid.UUID) store.RetentionSettings {
	if s, ok := stored[tenantID]; ok {
		s.Default = false
		return s
	}
	s := Defaults
	s.TenantID = tenantID
	return s
}

// Validate reports why a proposed setting cannot be stored.
//
// The database would refuse these too. Checking here as well is what turns "new
// row for relation violates check constraint" into something an administrator
// can read, and it is why the bounds are asserted against the constraints in a
// test rather than trusted to stay in step.
func Validate(s store.RetentionSettings) error {
	switch {
	case s.EventDays < MinEventDays || s.EventDays > MaxDays:
		return fmt.Errorf("event retention must be between %d and %d days", MinEventDays, MaxDays)
	case s.EvidenceDays < MinEvidenceDays || s.EvidenceDays > MaxDays:
		return fmt.Errorf("evidence retention must be between %d and %d days", MinEvidenceDays, MaxDays)
	case s.IncidentDays < MinIncidentDays || s.IncidentDays > MaxDays:
		return fmt.Errorf("incident retention must be between %d and %d days", MinIncidentDays, MaxDays)
	case s.LakeDays < MinLakeDays || s.LakeDays > MaxDays:
		return fmt.Errorf("log lake retention must be between %d and %d days", MinLakeDays, MaxDays)
	case s.ActivityDays != 0 && (s.ActivityDays < MinActivityDays || s.ActivityDays > MaxDays):
		return fmt.Errorf("activity log retention must be between %d and %d days", MinActivityDays, MaxDays)
	case s.EvidenceDays > s.EventDays:
		// Not arbitrary: evidence is a column on the event row, so the row's
		// deletion takes it regardless. Accepting the setting would store a
		// promise the schema cannot keep.
		return fmt.Errorf("evidence retention (%d days) cannot exceed event retention (%d days), "+
			"because evidence is stored on the event", s.EvidenceDays, s.EventDays)
	}
	return nil
}

// Run sweeps on a ticker until ctx ends.
func (s *Sweeper) Run(ctx context.Context, log *slog.Logger) {
	if log != nil {
		s.log = log
	}
	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()

	// Once at startup. A control plane redeployed every afternoon would
	// otherwise never reach a tick, and the first symptom would be a disk alert
	// a year later.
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

// Pass sweeps every tenant once, plus the shared expired-session sweep.
func (s *Sweeper) Pass(ctx context.Context) {
	now := s.now()

	// Recorded whatever happens below, including the early returns. The metric
	// that matters is "did a pass complete", and a pass that gave up because it
	// could not read settings still completed -- it just deleted nothing, which
	// the error counter says.
	var passErr error
	defer func() { s.metrics.WorkerPass("retention", passErr) }()

	// Expired sessions are not per-tenant and have no configurable window: an
	// expired session is dead by definition. This had a store method describing
	// itself as the retention sweep and no caller anywhere, so until now they
	// accumulated for the life of the deployment.
	if n, err := s.db.DeleteExpiredSessions(ctx, now); err != nil {
		passErr = err
		s.log.Warn("expired session sweep failed", "err", err)
	} else if n > 0 {
		s.log.Info("expired sessions deleted", "count", n)
	}

	tenants, err := s.db.AllTenantIDs(ctx)
	if err != nil {
		passErr = err
		s.log.Warn("retention sweep could not list tenants", "err", err)
		return
	}
	stored, err := s.db.AllRetentionSettings(ctx)
	if err != nil {
		// Falling back to Defaults here would delete on a schedule the tenant
		// did not choose, and in the direction that destroys data: a tenant
		// holding events for two years would have them cut to 400 days because
		// one query failed. Stop instead. Retention running late is recoverable;
		// retention running on the wrong numbers is not.
		passErr = err
		s.log.Warn("retention sweep could not read settings; skipping this pass", "err", err)
		return
	}

	// The cheap path first: whole partitions past every tenant's window. What
	// remains is what the row-wise loop below has to handle.
	if err := s.partitionPass(ctx, now, tenants, stored); err != nil {
		passErr = err
		s.log.Warn("retention partition pass failed", "err", err)
	}

	for _, tenantID := range tenants {
		if ctx.Err() != nil {
			return
		}
		settings := SettingsFor(stored, tenantID)
		if s.planCap != nil {
			settings = CapToPlan(settings, s.planCap(ctx, tenantID))
		}
		// The cold tier, on the same schedule and with the same plan-capped
		// settings as the hot one so there is one retention clock. Its failure
		// is the lake's and is logged and counted, but must not skip the
		// Postgres sweep for this tenant: the two tiers are independent copies.
		//
		// A legal hold stops it: the lake is a copy of the same events the
		// hold keeps in Postgres, and object storage has no SQL guard to
		// carry the rule, so the check is here. A hold that cannot be read
		// counts as one -- deleting late is recoverable, deleting held
		// records is not.
		lakeHeld := false
		if s.lake != nil || s.activity != nil {
			if _, err := s.db.GetLegalHold(ctx, tenantID); err == nil {
				lakeHeld = true
			} else if !errors.Is(err, store.ErrNoLegalHold) {
				lakeHeld = true
				passErr = err
				s.log.Warn("could not read legal hold; skipping the lake sweep", "tenant", tenantID, "err", err)
			}
		}
		if s.lake != nil && !lakeHeld {
			if err := s.lake(ctx, tenantID, settings); err != nil {
				passErr = err
				s.log.Warn("lake retention sweep failed", "tenant", tenantID, "err", err)
			}
		}
		// The activity archive is held by the same legal hold: it is the
		// audit record of what each device did.
		if s.activity != nil && !lakeHeld {
			if err := s.activity(ctx, tenantID, settings); err != nil {
				passErr = err
				s.log.Warn("activity archive retention sweep failed", "tenant", tenantID, "err", err)
			}
		}
		report, err := s.Tenant(ctx, tenantID, settings)
		if err != nil {
			// One tenant's failure must not stop the rest, for the same reason
			// the snapshot worker keeps going: a tenant missed is one tenant's
			// gap, a worker that gave up is everyone's.
			passErr = err
			s.log.Warn("retention sweep failed", "tenant", tenantID, "err", err)
			continue
		}
		if report.Deleted() {
			args := []any{
				"tenant", tenantID,
				"events", report.Events,
				"evidence", report.Evidence,
				"incidents", report.Incidents,
			}
			// The archive is where an archiving partition drop put the
			// protected rows, so its count sits beside the rest: a pass
			// that freed a month a hold was pinning is worth one log line.
			if report.ArchivedEvents > 0 {
				args = append(args, "archived_events", report.ArchivedEvents)
			}
			// Only when it happened. A `capped=null` on every line trains the
			// reader to skip the field that means "there is more to delete than
			// one pass can take", which is the one worth noticing.
			if len(report.Capped) > 0 {
				args = append(args, "capped", report.Capped)
			}
			s.log.Info("retention sweep deleted data", args...)
		}
	}
}

// ingestAcceptWindow is how far back partitions are kept for late events: ingest
// accepts events up to ingest.MaxEventAge (400 days) old, and maintenance keeps a
// partition for each month back to that, so the sweeper must not drop one of
// them as "empty". The extra month is not slack for its own sake: partitions are
// whole months, and the oldest one maintenance keeps can end up to 427 days ago,
// so a window of exactly MaxEventAge would drop it and maintenance would create
// it again an hour later, taking an exclusive lock on events each time.
// It is repeated here rather than imported to keep retention free of an ingest
// dependency; TestTheSweeperKeepsEveryPartitionIngestStillAccepts holds the
// numbers in step.
const ingestAcceptWindow = 432 * 24 * time.Hour

// partitionPass drops every events partition that holds nothing retention
// requires keeping IN PLACE. The cutoff per tenant is computed exactly as
// Pass does for Tenant (stored settings or Defaults, then the plan cap), and
// includes soft-deleted tenants because AllTenantIDs does.
//
// A partition whose only live rows are protected -- a legal hold or an open
// case (store/retention.go, "What no purge may take") -- is not kept forever:
// the archiving drop moves exactly those rows to events_archive (0133) and
// drops the now-unprotected partition, so retention frees the space the hold
// was pinning. The rows themselves are never erased by the drop; the archive
// is where a hold keeps them. Unprotected rows in a dropped partition are, by
// construction of the keep/drop check, past every tenant's window -- one DROP
// where a row-wise delete would have been.
func (s *Sweeper) partitionPass(ctx context.Context, now time.Time, tenants []uuid.UUID, stored map[uuid.UUID]store.RetentionSettings) error {
	cutoffs := make([]time.Time, len(tenants))
	for i, id := range tenants {
		settings := SettingsFor(stored, id)
		if s.planCap != nil {
			settings = CapToPlan(settings, s.planCap(ctx, id))
		}
		cutoffs[i] = days(now, settings.EventDays)
	}

	partitions, err := s.db.ListEventPartitions(ctx)
	if err != nil {
		return err
	}

	var firstErr error
	for _, p := range partitions { // oldest first
		if ctx.Err() != nil {
			return nil
		}
		// The current and future months are never dropped, whatever the
		// windows say: they are where ingest is writing.
		if p.To.After(now) {
			continue
		}
		// Ingest still accepts events dated up to ingestAcceptWindow back and
		// there is no default partition, so an EMPTY partition inside that
		// window must stay: maintenance keeps one there for late events, and
		// dropping it would only have it recreated within the hour. A partition
		// that holds rows is another matter. If every row in it has expired it is
		// dropped, as it always was -- one DROP instead of a row-by-row delete --
		// and maintenance puts an empty one back for the month.
		inWindow := p.To.After(now.Add(-ingestAcceptWindow))
		if inWindow {
			holding, _, err := s.db.EventPartitionContents(ctx, p)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if len(holding) == 0 {
				continue
			}
		}
		// The keep/drop decision is about UNPROTECTED rows: a row the window
		// would keep, of a tenant not under a hold and not behind an open
		// case. Protected rows no longer hold the partition up -- they are
		// archived instead, below -- and an unknown tenant still counts as
		// keep, so the row-wise sweep (Tenant) takes what it may out of a
		// kept partition, as it always has.
		live, err := s.db.EventPartitionHasUnprotectedLiveRows(ctx, p, tenants, cutoffs)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if live {
			continue
		}

		// Captured before the drop: afterwards there is nothing to ask.
		affected, estimated, err := s.db.EventPartitionContents(ctx, p)
		if err != nil {
			// Without it the audit entries cannot name whose data left; do not
			// drop without a record.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		// The archiving drop: protected rows move to events_archive in the same
		// transaction that drops the partition, and unprotected rows leave
		// with the DROP (they are past every tenant's window by the check
		// above). The plain DropEventPartition stays the safety net for the
		// API and the tests; the sweep is what owns the archive.
		archived, err := s.db.DropEventPartitionArchiving(ctx, p.Name)
		if err != nil {
			if errors.Is(err, store.ErrPartitionMaintenanceBusy) {
				s.log.Warn("events partition drop deferred; will retry next pass", "partition", p.Name)
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		s.log.Info("retention dropped events partition",
			"partition", p.Name, "estimated_rows", estimated, "archived", archived, "tenants", len(affected))
		s.metrics.Counter(metrics.RetentionPartitionsDropped,
			"Events partitions dropped by the retention sweep.", nil, 1)
		s.auditPartitionDrop(ctx, p, estimated, archived, affected, len(tenants))
	}
	return firstErr
}

// auditPartitionDrop records a drop in the chain of every tenant that had rows
// in the partition, so each tenant's record shows that its data left. The audit
// log is per tenant (there is no platform-level chain), hence one entry each.
// A failure to audit must not fail the drop it describes: the partition is
// already gone, and chain verification surfaces a gap anyway.
//
// archived is the archiving drop's protected-row count (0133): who kept what,
// and where it went. A partition that moved rows says so in the record that
// says its rest left.
func (s *Sweeper) auditPartitionDrop(ctx context.Context, p store.EventPartition, estimatedRows, archived int64, affected []uuid.UUID, tenantsConsidered int) {
	var from any
	if p.From != nil {
		from = p.From.UTC().Format(time.RFC3339)
	}
	detail, err := json.Marshal(map[string]any{
		"partition":          p.Name,
		"from":               from,
		"to":                 p.To.UTC().Format(time.RFC3339),
		"estimated_rows":     estimatedRows,
		"archived_rows":      archived,
		"archived_to":        "events_archive",
		"tenants_considered": tenantsConsidered,
	})
	if err != nil {
		detail = []byte(`{}`)
	}
	for _, id := range affected {
		if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
			TenantID:   id,
			OccurredAt: s.now(),
			Action:     "retention.partition_dropped",
			TargetType: "events_partition",
			TargetID:   p.Name,
			Detail:     detail,
		}); err != nil {
			s.log.Warn("could not audit events partition drop", "tenant", id, "partition", p.Name, "err", err)
		}
	}
}

// Tenant sweeps one tenant and records what it deleted in the audit log.
func (s *Sweeper) Tenant(ctx context.Context, tenantID uuid.UUID, settings store.RetentionSettings) (Report, error) {
	now := s.now()
	report := Report{TenantID: tenantID, Settings: settings}

	// Evidence first. If the pass is interrupted -- a shutdown, a cancelled
	// context, a cap reached -- the most sensitive class is the one that has
	// already been dealt with rather than the one still queued.
	n, capped, err := s.drain(ctx, "evidence", func(limit int) (int64, error) {
		return s.db.ExpireEvidenceBefore(ctx, tenantID, days(now, settings.EvidenceDays), limit)
	})
	report.Evidence = n
	if capped {
		report.Capped = append(report.Capped, "evidence")
	}
	if err != nil {
		return report, err
	}

	n, capped, err = s.drain(ctx, "events", func(limit int) (int64, error) {
		return s.db.PurgeEventsBefore(ctx, tenantID, days(now, settings.EventDays), limit)
	})
	report.Events = n
	if capped {
		report.Capped = append(report.Capped, "events")
	}
	if err != nil {
		return report, err
	}

	// Orphan AI transcripts left by partition drops (no FK onto partitioned
	// events). Bound the same way as every other class.
	if _, _, err = s.drain(ctx, "ai_transcripts", func(limit int) (int64, error) {
		return s.db.PurgeOrphanAITranscripts(ctx, tenantID, limit)
	}); err != nil {
		return report, err
	}

	n, _, err = s.drain(ctx, "checkins", func(limit int) (int64, error) {
		return s.db.PurgeCheckinsBefore(ctx, tenantID, days(now, settings.EventDays), limit)
	})
	report.Checkins = n
	if err != nil {
		return report, err
	}

	// The archive's rows are events too: 0133's archiving drop moved a
	// partition's protected rows there, and they carry the same window as
	// the live table. Once the protection lapses (the hold released, the
	// case resolved) and they are past the window, they expire here,
	// batched like the rest. While protected they are kept, by the same
	// guards the live purge uses.
	n, capped, err = s.drain(ctx, "archived_events", func(limit int) (int64, error) {
		return s.db.PurgeProtectedEventsArchiveBefore(ctx, tenantID, days(now, settings.EventDays), limit)
	})
	report.ArchivedEvents = n
	if capped {
		report.Capped = append(report.Capped, "archived_events")
	}
	if err != nil {
		return report, err
	}

	// An employee's "this was a false positive" report, and its comment,
	// expire with the events they are about.
	n, _, err = s.drain(ctx, "employee_reports", func(limit int) (int64, error) {
		return s.db.PurgeEmployeeReportsBefore(ctx, tenantID, days(now, settings.EventDays), limit)
	})
	report.EmployeeReports = n
	if err != nil {
		return report, err
	}

	n, capped, err = s.drain(ctx, "incidents", func(limit int) (int64, error) {
		return s.db.PurgeIncidentsBefore(ctx, tenantID, days(now, settings.IncidentDays), limit)
	})
	report.Incidents = n
	if capped {
		report.Capped = append(report.Capped, "incidents")
	}
	if err != nil {
		return report, err
	}

	// The purge queries themselves refuse to touch open incidents, the events
	// behind them, and anything of a tenant under a legal hold; this is the
	// log line that tells the operator why a tenant's data kept its age, not
	// a second guard.
	if hold, err := s.db.GetLegalHold(ctx, tenantID); err == nil {
		report.Held = hold.Scope
		s.log.Info("retention paused by a legal hold (events, evidence, employee reports, incidents)",
			"tenant", tenantID, "held_at", hold.HeldAt, "scope", hold.Scope, "reason", hold.Reason)
	}

	s.audit(ctx, report)
	s.recordRun(ctx, now, report)
	return report, nil
}

// recordRun appends the pass to the tenant's deletion log (gaps-p8, GC10):
// what it deleted by kind, never what the rows said. A pass that deleted
// nothing is recorded too, so the console can say when the sweep last ran
// and when it runs next. Best effort, like the audit entry.
func (s *Sweeper) recordRun(ctx context.Context, at time.Time, r Report) {
	if err := s.db.RecordRetentionRun(ctx, r.TenantID, store.RetentionRun{
		RanAt: at, Events: r.Events, Evidence: r.Evidence, Incidents: r.Incidents,
		ArchivedEvents: r.ArchivedEvents, EmployeeReports: r.EmployeeReports,
		Capped: r.Capped, Held: r.Held,
	}); err != nil {
		s.log.Warn("could not record retention run", "tenant", r.TenantID, "err", err)
	}
}

// drain calls one batch delete until it stops finding rows or hits the cap.
func (s *Sweeper) drain(ctx context.Context, class string, batch func(limit int) (int64, error)) (total int64, capped bool, err error) {
	for total < MaxPerTenantPerClass {
		if ctx.Err() != nil {
			// Not an error. Everything deleted so far is committed, and the
			// next pass picks up where this one stopped -- which is the point
			// of batching.
			return total, false, nil
		}
		limit := Batch
		if remaining := MaxPerTenantPerClass - total; int64(limit) > remaining {
			limit = int(remaining)
		}
		n, err := batch(limit)
		if err != nil {
			return total, false, fmt.Errorf("%s: %w", class, err)
		}
		total += n
		// A short batch means the predicate is exhausted. Testing this rather
		// than n == 0 saves one empty round trip per class per pass, which over
		// a fleet on a six-hourly timer is most of the queries this job runs.
		if n < int64(limit) {
			return total, false, nil
		}
	}
	return total, true, nil
}

// audit records the deletion. Nothing is written when nothing was deleted: a
// sweep that finds nothing to do runs four times a day forever, and an audit log
// full of "deleted 0 rows" is one an analyst stops reading.
func (s *Sweeper) audit(ctx context.Context, r Report) {
	if !r.Deleted() {
		return
	}
	detail, err := json.Marshal(r)
	if err != nil {
		detail = []byte(`{}`)
	}
	// Audit failure must not fail the deletion it describes; the rows are
	// already gone, and the chain verification surfaces a gap anyway. Same
	// reasoning as enrollment's audit helper.
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID:   r.TenantID,
		OccurredAt: s.now(),
		// No actor: this is the scheduled job, and inventing one would put a
		// person's name against a deletion they did not perform.
		Action:     "retention.swept",
		TargetType: "tenant",
		TargetID:   r.TenantID.String(),
		Detail:     detail,
	}); err != nil {
		s.log.Warn("could not audit retention sweep", "tenant", r.TenantID, "err", err)
	}
}

// days returns the cutoff for a window expressed in days.
func days(now time.Time, n int) time.Time {
	return now.Add(-time.Duration(n) * 24 * time.Hour)
}
