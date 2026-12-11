package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// MaxObjectsPerTenantPerPass caps one tenant's deletions in one pass, as the
// event lake's sweep does: a tenant that has just shortened its window must not
// hold the pass while a year of objects goes. The rest drains next pass.
const MaxObjectsPerTenantPerPass = 20_000

// Sweeper deletes archived activity older than a tenant's activity_days, by
// whole UTC day. A day goes only when it lies entirely before today minus
// activity_days, so a record is kept at least that long and at most a day
// longer. Safe on every replica at once: Delete is idempotent.
type Sweeper struct {
	store objstore.Store
	now   func() time.Time
	log   *slog.Logger
	audit func(ctx context.Context, e store.AuditEntry) error
}

// NewSweeper builds an activity-archive sweeper. now, log and audit may be nil.
func NewSweeper(st objstore.Store, now func() time.Time, log *slog.Logger,
	audit func(ctx context.Context, e store.AuditEntry) error) *Sweeper {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Sweeper{store: st, now: now, log: log, audit: audit}
}

// Tenant sweeps one tenant; its signature is what retention.Sweeper.WithActivity
// takes. An ActivityDays of zero or less deletes nothing: unset is never "keep
// no days".
func (sw *Sweeper) Tenant(ctx context.Context, tenant uuid.UUID, settings store.RetentionSettings) error {
	if settings.ActivityDays <= 0 {
		return nil
	}
	today := sw.now().UTC().Truncate(24 * time.Hour)
	cutoff := today.AddDate(0, 0, -settings.ActivityDays)

	days, err := sw.listDays(ctx, tenant)
	if err != nil {
		return err
	}
	var (
		objects, size int64
		first, last   time.Time
		capped        bool
		firstErr      error
	)
	for _, d := range days {
		if !d.Before(cutoff) || ctx.Err() != nil {
			break // days are oldest first
		}
		n, b, err := sw.deleteDay(ctx, tenant, d, MaxObjectsPerTenantPerPass-int(objects))
		objects += int64(n)
		size += b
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
		sw.auditSweep(ctx, tenant, settings.ActivityDays, objects, size, first, last, capped)
		sw.log.Info("activity archive retention deleted objects", "tenant", tenant, "objects", objects,
			"from_day", first.Format("2006-01-02"), "to_day", last.Format("2006-01-02"), "capped", capped)
	}
	return firstErr
}

// listDays enumerates the tenant's dt= prefixes, oldest first. A prefix that
// does not parse is ignored: the sweep never acts on a path it cannot read.
func (sw *Sweeper) listDays(ctx context.Context, tenant uuid.UUID) ([]time.Time, error) {
	root := TenantPrefix(tenant)
	var days []time.Time
	token := ""
	for {
		res, err := sw.store.List(ctx, root, objstore.ListOptions{Delimiter: "/", Token: token})
		if err != nil {
			return nil, fmt.Errorf("activity: list days: %w", err)
		}
		for _, p := range res.Prefixes {
			rest, ok := strings.CutPrefix(p, root+"dt=")
			if !ok {
				continue
			}
			d, err := time.Parse("2006-01-02", strings.TrimSuffix(rest, "/"))
			if err == nil {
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

// deleteDay removes up to max objects under one day. It re-lists from the
// start each round: a token into a shrinking listing can skip entries.
func (sw *Sweeper) deleteDay(ctx context.Context, tenant uuid.UUID, day time.Time, max int) (int, int64, error) {
	prefix := DayPrefix(tenant, day)
	deleted := 0
	var size int64
	for deleted < max {
		res, err := sw.store.List(ctx, prefix, objstore.ListOptions{Limit: 1000})
		if err != nil {
			return deleted, size, fmt.Errorf("activity: list %s: %w", prefix, err)
		}
		if len(res.Objects) == 0 {
			return deleted, size, nil
		}
		for _, o := range res.Objects {
			if deleted >= max {
				return deleted, size, nil
			}
			if err := sw.store.Delete(ctx, o.Key); err != nil {
				return deleted, size, fmt.Errorf("activity: delete %s: %w", o.Key, err)
			}
			deleted++
			size += o.Size
		}
	}
	return deleted, size, nil
}

func (sw *Sweeper) auditSweep(ctx context.Context, tenant uuid.UUID, keepDays int, objects, size int64, first, last time.Time, capped bool) {
	if sw.audit == nil {
		return
	}
	detail, err := json.Marshal(map[string]any{
		"objects":       objects,
		"bytes":         size,
		"from_day":      first.Format("2006-01-02"),
		"to_day":        last.Format("2006-01-02"),
		"activity_days": keepDays,
		"capped":        capped,
	})
	if err != nil {
		detail = []byte(`{}`)
	}
	// The objects are already gone; an audit failure must not fail the pass.
	if err := sw.audit(ctx, store.AuditEntry{
		TenantID:   tenant,
		OccurredAt: sw.now(),
		Action:     "retention.activity_swept",
		TargetType: "tenant",
		TargetID:   tenant.String(),
		Detail:     detail,
	}); err != nil {
		sw.log.Warn("could not audit activity archive retention sweep", "tenant", tenant, "err", err)
	}
}
