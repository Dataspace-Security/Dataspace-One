package lake

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// MaxObjectsPerTenantPerPass caps one tenant's deletions in one pass, for the
// reason retention.MaxPerTenantPerClass exists: a tenant that has just shortened
// its window must not hold the sweep while two years of objects are removed.
// The remainder drains over the following passes and the audit entry says so.
const MaxObjectsPerTenantPerPass = 20_000

// Sweeper deletes lake objects older than a tenant's lake_days.
//
// It is safe to run on every replica at once: deleting an object that another
// replica already deleted is not an error (objstore.Store.Delete is
// idempotent), so there is no lease to hold.
//
// Deletion is by whole UTC day, because a day is the unit of the key layout. A
// day is removed only when it lies entirely before today minus lake_days, so a
// record is kept for at least lake_days and at most one day longer.
type Sweeper struct {
	store objstore.Store
	now   func() time.Time
	log   *slog.Logger
	reg   *metrics.Registry
	// audit records what was deleted in the tenant's hash chain. Nil means no
	// audit (tests); main.go wires store.DB.AppendAudit.
	audit func(ctx context.Context, e store.AuditEntry) error
}

// NewSweeper builds a lake retention sweeper. now, log, reg and audit may be nil.
func NewSweeper(st objstore.Store, now func() time.Time, log *slog.Logger, reg *metrics.Registry,
	audit func(ctx context.Context, e store.AuditEntry) error) *Sweeper {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Sweeper{store: st, now: now, log: log, reg: reg, audit: audit}
}

// Tenant sweeps one tenant. Its signature is what retention.Sweeper.WithLake
// takes, and the settings it receives are already capped to the tenant's plan,
// so a plan that keeps 30 days of events shortens the lake window to match.
//
// A LakeDays of zero or less deletes nothing: it means the value is unset, and
// "unset" must never be read as "keep no days".
func (sw *Sweeper) Tenant(ctx context.Context, tenant uuid.UUID, settings store.RetentionSettings) error {
	if settings.LakeDays <= 0 {
		return nil
	}
	today := sw.now().UTC().Truncate(24 * time.Hour)
	cutoff := today.AddDate(0, 0, -settings.LakeDays)

	days, err := sw.listDays(ctx, tenant)
	if err != nil {
		return err
	}
	var doomed []time.Time
	for _, d := range days {
		if d.Before(cutoff) {
			doomed = append(doomed, d)
		}
	}
	if len(doomed) == 0 {
		return nil
	}

	var (
		objects, bytes int64
		first, last    time.Time
		capped         bool
		firstErr       error
	)
	for _, d := range doomed {
		if ctx.Err() != nil {
			break
		}
		n, b, err := sw.deleteDay(ctx, tenant, d, MaxObjectsPerTenantPerPass-int(objects))
		objects += int64(n)
		bytes += b
		if n > 0 {
			if first.IsZero() {
				first = d
			}
			last = d
		}
		if err != nil {
			firstErr = err
			break
		}
		if objects >= MaxObjectsPerTenantPerPass {
			capped = true
			break
		}
	}

	if objects > 0 {
		sw.reg.Counter(metrics.RetentionLakeObjectsDeleted,
			"Log-lake objects deleted by the retention sweep.", nil, float64(objects))
		sw.auditSweep(ctx, tenant, settings.LakeDays, objects, bytes, first, last, capped)
		sw.log.Info("lake retention deleted objects",
			"tenant", tenant, "objects", objects, "from_day", first.Format("2006-01-02"),
			"to_day", last.Format("2006-01-02"), "capped", capped)
	}
	return firstErr
}

// listDays enumerates the dt= prefixes under the tenant, oldest first. A prefix
// that does not parse is ignored: the sweep never acts on a path it cannot read.
func (sw *Sweeper) listDays(ctx context.Context, tenant uuid.UUID) ([]time.Time, error) {
	var days []time.Time
	token := ""
	for {
		res, err := sw.store.List(ctx, TenantPrefix(tenant), objstore.ListOptions{Delimiter: "/", Token: token})
		if err != nil {
			return nil, fmt.Errorf("lake: list days: %w", err)
		}
		for _, p := range res.Prefixes {
			if d, ok := ParseDay(tenant, p); ok {
				days = append(days, d)
			}
		}
		if res.NextToken == "" {
			break
		}
		token = res.NextToken
	}
	sort.Slice(days, func(i, j int) bool { return days[i].Before(days[j]) })
	return days, nil
}

// deleteDay removes up to max objects under one day and reports how many (and
// how many bytes) went.
func (sw *Sweeper) deleteDay(ctx context.Context, tenant uuid.UUID, day time.Time, max int) (int, int64, error) {
	prefix := DayPrefix(tenant, day)
	deleted := 0
	var bytes int64
	for deleted < max {
		// Re-list from the start each round rather than paging with a token:
		// the page just deleted is gone, and a token into a shrinking listing
		// can skip entries on some backends.
		res, err := sw.store.List(ctx, prefix, objstore.ListOptions{Limit: 1000})
		if err != nil {
			return deleted, bytes, fmt.Errorf("lake: list %s: %w", prefix, err)
		}
		if len(res.Objects) == 0 {
			return deleted, bytes, nil
		}
		for _, o := range res.Objects {
			if deleted >= max {
				return deleted, bytes, nil
			}
			if err := sw.store.Delete(ctx, o.Key); err != nil {
				return deleted, bytes, fmt.Errorf("lake: delete %s: %w", o.Key, err)
			}
			deleted++
			bytes += o.Size
		}
	}
	return deleted, bytes, nil
}

func (sw *Sweeper) auditSweep(ctx context.Context, tenant uuid.UUID, lakeDays int, objects, bytes int64, first, last time.Time, capped bool) {
	if sw.audit == nil {
		return
	}
	detail, err := json.Marshal(map[string]any{
		"objects":   objects,
		"bytes":     bytes,
		"from_day":  first.Format("2006-01-02"),
		"to_day":    last.Format("2006-01-02"),
		"lake_days": lakeDays,
		"capped":    capped,
	})
	if err != nil {
		detail = []byte(`{}`)
	}
	// Audit failure must not fail the deletion it describes: the objects are
	// already gone and chain verification surfaces a gap. Same rule as the
	// Postgres sweep.
	if err := sw.audit(ctx, store.AuditEntry{
		TenantID:   tenant,
		OccurredAt: sw.now(),
		Action:     "retention.lake_swept",
		TargetType: "tenant",
		TargetID:   tenant.String(),
		Detail:     detail,
	}); err != nil {
		sw.log.Warn("could not audit lake retention sweep", "tenant", tenant, "err", err)
	}
}
