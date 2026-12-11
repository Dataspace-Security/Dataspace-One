package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Worker tuning.
const (
	// DefaultInterval is how often the worker looks for due connectors.
	DefaultInterval = 30 * time.Second
	// DefaultParallel is how many connectors sync at once on one replica.
	DefaultParallel = 2
	// DefaultBudget is how many files one run reads before it yields to
	// other tenants, for a provider that can resume from its cursor.
	DefaultBudget = 2000
	// HardCap is the most a run reads even for a provider that cannot
	// resume (Box's first walk, a database): past it the run stops, and as
	// it did not complete, nothing is retired.
	HardCap = 50000
	// DefaultDeadline bounds one run; LeaseTTL outlasts it, so a run cannot
	// outlive its own lease and overlap another replica's (the SIEM
	// forwarder's reasoning, internal/server/siem/forwarder.go).
	DefaultDeadline = 20 * time.Minute
	LeaseTTL        = 30 * time.Minute
	// maxBackoff caps the backoff after repeated failures.
	maxBackoff = 6 * time.Hour
)

// Backoff is the wait after the nth consecutive failure: 5 minutes,
// doubling, at most 6 hours.
func Backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := 5 * time.Minute
	for i := 1; i < failures && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// Worker syncs due connectors. Safe on every replica: a connector is synced
// only by the replica holding its lease.
type Worker struct {
	svc      *Service
	holder   string
	Interval time.Duration
	Parallel int
	Budget   int
	Deadline time.Duration
	Log      *slog.Logger
	now      func() time.Time
}

// NewWorker builds the worker; holder names this replica in leases.
func NewWorker(svc *Service, holder string) *Worker {
	if holder == "" {
		holder = uuid.NewString()
	}
	return &Worker{svc: svc, holder: holder, Interval: DefaultInterval, Parallel: DefaultParallel,
		Budget: DefaultBudget, Deadline: DefaultDeadline, Log: slog.Default(), now: time.Now}
}

// Run passes every Interval until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		if _, err := w.Pass(ctx); err != nil && ctx.Err() == nil {
			w.Log.Warn("connectors: pass failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// FairRounds orders due connectors so no tenant waits behind another's:
// round n holds each tenant's nth connector, tenants in order of their
// longest-waiting connector. Within a round a tenant has at most one
// connector, so one tenant never holds every worker slot.
func FairRounds(due []store.Connector) [][]store.Connector {
	byTenant := map[uuid.UUID][]store.Connector{}
	var order []uuid.UUID
	sorted := append([]store.Connector(nil), due...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].NextRunAt.Before(sorted[j].NextRunAt) })
	for _, c := range sorted {
		if _, ok := byTenant[c.TenantID]; !ok {
			order = append(order, c.TenantID)
		}
		byTenant[c.TenantID] = append(byTenant[c.TenantID], c)
	}
	var rounds [][]store.Connector
	for n := 0; ; n++ {
		var round []store.Connector
		for _, t := range order {
			if n < len(byTenant[t]) {
				round = append(round, byTenant[t][n])
			}
		}
		if len(round) == 0 {
			return rounds
		}
		rounds = append(rounds, round)
	}
}

// Pass syncs every due connector this replica can lease, and reports how
// many it synced.
func (w *Worker) Pass(ctx context.Context) (int, error) {
	due, err := w.svc.DB.DueConnectors(ctx, w.now(), 100)
	if err != nil {
		return 0, err
	}
	parallel := max(w.Parallel, 1)
	var mu sync.Mutex
	synced := 0
	for _, round := range FairRounds(due) {
		sem := make(chan struct{}, parallel)
		var wg sync.WaitGroup
		for _, c := range round {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(c store.Connector) {
				defer wg.Done()
				defer func() { <-sem }()
				ran, err := w.SyncOne(ctx, c.TenantID, c.ID)
				if err != nil && ctx.Err() == nil {
					w.Log.Warn("connectors: sync failed", "connector", c.ID, "tenant", c.TenantID, "err", err)
				}
				if ran {
					mu.Lock()
					synced++
					mu.Unlock()
				}
			}(c)
		}
		wg.Wait()
	}
	return synced, ctx.Err()
}

// SyncOne leases one connector and syncs it. ran is false when another
// replica held it (or it is no longer due). The error is a failure to
// record the outcome; a provider failure is recorded on the connector.
func (w *Worker) SyncOne(ctx context.Context, tenantID, id uuid.UUID) (ran bool, err error) {
	ok, c, err := w.svc.DB.LeaseConnector(ctx, tenantID, id, w.holder, LeaseTTL)
	if err != nil || !ok {
		return false, err
	}
	out := w.run(ctx, c)
	// Recorded even when ctx was cancelled mid-run: the cursor reached is
	// progress worth keeping.
	if _, err := w.svc.DB.FinishConnectorSync(context.WithoutCancel(ctx), tenantID, id, w.holder, out); err != nil {
		return true, err
	}
	return true, nil
}

type runState struct {
	w        *Worker
	ctx      context.Context
	c        store.Connector
	cfg      Config
	p        Provider
	existing map[string]store.ConnectorFinding
	gen      string
	maxBytes int64

	pending  []store.ConnectorFinding
	deletes  []string
	prefixes []string

	seen, inspected, itemErrors int
	// skipped counts items the provider could not read, by reason
	// (NotInspectable); they are not inspected and not clean.
	skipped map[string]int
	stopErr error
}

func (w *Worker) run(parent context.Context, c store.Connector) store.SyncOutcome {
	now := w.now()
	interval := time.Duration(c.IntervalMinutes) * time.Minute
	fail := func(err error, cursor json.RawMessage) store.SyncOutcome {
		var rl *RateLimited
		back := Backoff(c.ConsecutiveFailures + 1)
		if errors.As(err, &rl) {
			// The provider said when; asking sooner only earns a longer
			// wait. Not counted harder than any other failure, but the
			// wait is the provider's.
			back = rl.After
		}
		until := now.Add(back)
		return store.SyncOutcome{Err: PublicError(err), Cursor: cursor, BackoffUntil: &until, NextRunAt: until}
	}

	ctx, cancel := context.WithTimeout(parent, w.Deadline)
	defer cancel()
	p, cfg, err := w.svc.Open(ctx, c)
	if err != nil {
		return fail(err, nil)
	}
	existing, err := w.svc.DB.ConnectorFindingsByRef(ctx, c.TenantID, c.ID)
	if err != nil {
		return fail(errors.New("connectors: reading stored findings failed"), nil)
	}
	cur := Cursor{}
	_ = json.Unmarshal(c.Cursor, &cur)

	st := &runState{w: w, ctx: ctx, c: c, cfg: cfg, p: p, existing: existing, gen: uuid.NewString(),
		maxBytes: int64(cfg.MaxFileMB) << 20}
	next, prog, syncErr := p.Sync(ctx, cur, st.emit)
	flushErr := st.flush()
	nextJSON, _ := json.Marshal(next)

	switch {
	case flushErr != nil:
		return fail(errors.New("connectors: storing findings failed"), nil)
	case errors.Is(syncErr, ErrBudget) || (syncErr != nil && errors.Is(syncErr, context.DeadlineExceeded) && parent.Err() == nil && p.Resumable()):
		// Yielded at the budget or the deadline: progress is kept and the
		// connector comes round again soon, after other tenants have had
		// their turn.
		return store.SyncOutcome{Cursor: nextJSON, NextRunAt: now.Add(time.Minute), Partial: true,
			Seen: st.seen, Inspected: st.inspected, ItemErrors: st.itemErrors, Skipped: st.skipped}
	case syncErr != nil:
		if st.stopErr != nil {
			syncErr = st.stopErr
		}
		return fail(syncErr, nextJSON)
	}
	if prog.Full && prog.Complete {
		if _, err := w.svc.DB.RetireConnectorFindings(ctx, c.TenantID, c.ID, st.gen); err != nil {
			return fail(errors.New("connectors: retiring findings failed"), nextJSON)
		}
	}
	nextRun := now.Add(interval)
	if !prog.Complete {
		nextRun = now.Add(time.Minute)
	}
	return store.SyncOutcome{Cursor: nextJSON, NextRunAt: nextRun, Partial: !prog.Complete,
		Seen: st.seen, Inspected: st.inspected, ItemErrors: st.itemErrors, Skipped: st.skipped}
}

// emit handles one item from the provider.
func (st *runState) emit(it Item) error {
	st.seen++
	if it.Deleted {
		if it.Prefix {
			st.prefixes = append(st.prefixes, it.Ref)
		}
		st.deletes = append(st.deletes, it.Ref)
		return st.maybeFlush()
	}
	if it.Folder {
		return nil
	}
	if st.inspected >= HardCap || (st.p.Resumable() && st.inspected >= max(st.w.Budget, 1)) {
		return ErrBudget
	}
	prev, had := st.existing[it.Ref]
	f := store.ConnectorFinding{ItemRef: it.Ref, Path: it.Path, WebURL: it.WebURL, SizeBytes: it.Size,
		ModifiedAt: it.Modified, Owner: it.Owner, Version: it.Version}
	if had && it.Version != "" && prev.Version == it.Version {
		// Same content as last time: keep its inspection, refresh the rest.
		f.Label, f.Matches, f.Datasets, f.Truncated, f.ContentHash = prev.Label, prev.Matches, prev.Datasets, prev.Truncated, prev.ContentHash
	} else {
		if it.Size == 0 && !it.SizeUnknown && it.Content == nil {
			if had {
				st.deletes = append(st.deletes, it.Ref)
			}
			return st.maybeFlush()
		}
		data, truncated, err := st.p.Download(st.ctx, it, st.maxBytes)
		var ni *NotInspectable
		if errors.As(err, &ni) {
			// Listed but unreadable: counted as skipped with its reason,
			// never as inspected and clean.
			if st.skipped == nil {
				st.skipped = map[string]int{}
			}
			st.skipped[ni.Reason]++
			if had {
				st.deletes = append(st.deletes, it.Ref)
			}
			return st.maybeFlush()
		}
		if err != nil {
			return st.itemFailed(err)
		}
		st.inspected++
		res := Inspect(st.w.svc.Registry, data, truncated, int(st.maxBytes))
		if !res.Sensitive() {
			if had {
				st.deletes = append(st.deletes, it.Ref)
			}
			return st.maybeFlush()
		}
		f.Label, f.Matches, f.Truncated, f.ContentHash = res.Label.Name, res.Matches, res.Truncated, res.Hash
	}
	shares, err := st.p.Shares(st.ctx, it.Ref, it.Owner)
	if err != nil {
		if e := st.itemFailed(err); e != nil {
			return e
		}
		shares, f.Exposure = nil, prev.Exposure
	} else if shares != nil || st.c.Kind == KindM365 || st.c.Kind == KindGoogle || st.c.Kind == KindDropbox || st.c.Kind == KindBox {
		f.Exposure = Widest(shares)
	}
	// Automatic actions, only when something changed: a new finding, or a
	// different label or exposure. A finding left as it was is not acted on
	// (or its owner mailed) again on every sync.
	if st.c.Remediate && (!had || prev.Label != f.Label || prev.Exposure != f.Exposure) {
		changed := false
		for _, action := range autoActionsFor(st.cfg, f.Label, f.Exposure) {
			rec, err := st.w.svc.act(st.ctx, st.p, st.cfg, st.c, Target{Ref: it.Ref, Path: it.Path, Label: f.Label,
				Owner: it.Owner, Exposure: f.Exposure}, action, "automatic", Actor{})
			if err != nil {
				st.stopErr = err
				return err
			}
			changed = changed || (rec.Status == "done" && action != ActionNotifyOwner && action != ActionApplyLabel)
		}
		if changed {
			if now, err := st.p.Shares(st.ctx, it.Ref, it.Owner); err == nil {
				shares, f.Exposure = now, Widest(now)
			}
		}
	}
	if shares == nil {
		shares = []Share{}
	}
	f.Sharing, _ = json.Marshal(shares)
	st.pending = append(st.pending, f)
	return st.maybeFlush()
}

// itemFailed counts a failure on one item and carries on, unless it is the
// provider rate limiting, which stops the run.
func (st *runState) itemFailed(err error) error {
	var rl *RateLimited
	if errors.As(err, &rl) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	st.itemErrors++
	return nil
}

func (st *runState) maybeFlush() error {
	if len(st.pending)+len(st.deletes) < 100 {
		return nil
	}
	return st.flush()
}

func (st *runState) flush() error {
	ctx := context.WithoutCancel(st.ctx)
	db := st.w.svc.DB
	if err := db.UpsertConnectorFindings(ctx, st.c.TenantID, st.c.ID, st.gen, st.pending); err != nil {
		st.stopErr = err
		return err
	}
	for _, f := range st.pending {
		st.existing[f.ItemRef] = f
	}
	if _, err := db.DeleteConnectorFindings(ctx, st.c.TenantID, st.c.ID, st.deletes); err != nil {
		st.stopErr = err
		return err
	}
	for _, p := range st.prefixes {
		if _, err := db.DeleteConnectorFindingsUnder(ctx, st.c.TenantID, st.c.ID, p); err != nil {
			st.stopErr = err
			return err
		}
	}
	for _, r := range st.deletes {
		delete(st.existing, r)
	}
	st.pending, st.deletes, st.prefixes = st.pending[:0], st.deletes[:0], st.prefixes[:0]
	return nil
}
