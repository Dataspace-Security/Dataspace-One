// Package jobs runs the control plane's durable background jobs (PRD 24).
//
// The queue itself -- leases, priorities, per-tenant fairness, dead letters
// -- is SQL in internal/server/store/jobs.go, so every replica agrees on it.
// This package is the worker loop on top: it claims due jobs for the kinds
// it has handlers for, runs each with its lease kept alive, records the
// outcome with exponential backoff on failure, and publishes queue depths
// for the patch and job queues so an alert can fire on a queue that is not
// draining (deploy/monitoring/alert-rules.yml).
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Handler runs one job. A returned error is retried with backoff unless it
// wraps ErrPermanent, which sends the job straight to the dead letters. The
// result is stored on the job row.
type Handler func(ctx context.Context, job store.Job) (result any, err error)

// ErrPermanent marks a failure no retry can fix: bad input, a row that no
// longer exists.
var ErrPermanent = errors.New("jobs: permanent failure")

// Defaults.
const (
	DefaultLease     = 2 * time.Minute
	DefaultPoll      = 5 * time.Second
	DefaultBatch     = 8
	DefaultPerTenant = 2
	maxBackoff       = time.Hour
)

// Runner claims and runs jobs.
type Runner struct {
	db       *store.DB
	holder   string
	handlers map[string]Handler
	lease    time.Duration
	poll     time.Duration
	batch    int
	perTen   int
	reg      *metrics.Registry
	log      *slog.Logger
	wake     chan struct{}
	mu       sync.Mutex
}

// New builds a runner. The holder name identifies this replica on the rows
// it leases: host name and process id, so an operator reading a stuck job
// can tell which process holds it.
func New(db *store.DB, reg *metrics.Registry, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	host, _ := os.Hostname()
	return &Runner{db: db, holder: fmt.Sprintf("%s/%d/%s", host, os.Getpid(), uuid.NewString()[:8]),
		handlers: map[string]Handler{}, lease: DefaultLease, poll: DefaultPoll, batch: DefaultBatch,
		perTen: DefaultPerTenant, reg: reg, log: log, wake: make(chan struct{}, 1)}
}

// Handle registers the handler for a kind. Call before Run.
func (r *Runner) Handle(kind string, h Handler) {
	r.mu.Lock()
	r.handlers[kind] = h
	r.mu.Unlock()
}

// SetLease changes the lease length. Tests only, in practice.
func (r *Runner) SetLease(d time.Duration) { r.lease = d }

// Enqueue adds a job and wakes this replica's loop, so a job someone is
// waiting for starts within a moment rather than at the next poll.
func (r *Runner) Enqueue(ctx context.Context, j store.NewJob) (uuid.UUID, error) {
	id, err := r.db.EnqueueJob(ctx, j)
	if err == nil {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
	return id, err
}

func (r *Runner) kinds() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.handlers))
	for k := range r.handlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Run polls until ctx ends. Queue depths are published every pass.
func (r *Runner) Run(ctx context.Context) {
	t := time.NewTicker(r.poll)
	defer t.Stop()
	for {
		n, err := r.RunOnce(ctx)
		r.reg.WorkerPass("jobs", err)
		if err != nil && ctx.Err() == nil {
			r.log.Warn("background job pass failed", "err", err)
		}
		r.PublishDepths(ctx)
		if n > 0 {
			continue // there may be more due; do not wait a full poll
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

// RunOnce claims one batch and runs it to completion, concurrently. It
// returns how many jobs it ran.
func (r *Runner) RunOnce(ctx context.Context) (int, error) {
	kinds := r.kinds()
	if len(kinds) == 0 {
		return 0, nil
	}
	claimed, err := r.db.ClaimJobs(ctx, r.holder, kinds, r.lease, r.batch, r.perTen)
	if err != nil {
		return 0, err
	}
	var wg sync.WaitGroup
	for _, j := range claimed {
		wg.Add(1)
		go func(j store.Job) {
			defer wg.Done()
			r.runOne(ctx, j)
		}(j)
	}
	wg.Wait()
	return len(claimed), nil
}

func (r *Runner) runOne(parent context.Context, j store.Job) {
	r.mu.Lock()
	h := r.handlers[j.Kind]
	r.mu.Unlock()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	// Keep the lease alive at a third of its length while the handler runs.
	// If the lease is lost -- this replica stalled long enough for another
	// to take the job -- cancel the handler: two workers on one job is the
	// thing leases exist to prevent.
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(r.lease / 3)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if err := r.db.ExtendJobLease(ctx, j.TenantID, j.ID, r.holder, r.lease); errors.Is(err, store.ErrJobLeaseLost) {
					r.log.Warn("background job lease lost; stopping it", "job", j.ID, "kind", j.Kind)
					cancel()
					return
				}
			}
		}
	}()

	result, err := safeRun(ctx, h, j)
	close(done)

	bg := context.WithoutCancel(parent)
	if err == nil {
		if cerr := r.db.CompleteJob(bg, j.TenantID, j.ID, r.holder, result); cerr != nil && !errors.Is(cerr, store.ErrJobLeaseLost) {
			r.log.Warn("could not record a finished job", "job", j.ID, "err", cerr)
		}
		return
	}
	dead, ferr := r.db.FailJob(bg, j.TenantID, j.ID, r.holder, err.Error(), Backoff(j.Attempts), errors.Is(err, ErrPermanent))
	if ferr != nil && !errors.Is(ferr, store.ErrJobLeaseLost) {
		r.log.Warn("could not record a failed job", "job", j.ID, "err", ferr)
	}
	if dead {
		r.reg.Counter(metrics.JobsDeadLettered, "Background jobs that used their attempts or failed permanently.",
			map[string]string{"kind": j.Kind}, 1)
		r.log.Error("background job dead-lettered", "job", j.ID, "kind", j.Kind, "tenant", j.TenantID, "err", err)
	}
}

func safeRun(ctx context.Context, h Handler, j store.Job) (result any, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("%w: handler panicked: %v", ErrPermanent, v)
		}
	}()
	if h == nil {
		return nil, fmt.Errorf("%w: no handler for %q", ErrPermanent, j.Kind)
	}
	return h(ctx, j)
}

// Backoff is the wait before attempt n+1: 30 s doubled per attempt, capped
// at an hour.
func Backoff(attempts int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < attempts && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// PublishDepths writes the job and patch queue gauges. Every state that has
// ever been seen is written each pass, zero included, so a drained queue
// reads 0 instead of keeping its last non-zero value.
func (r *Runner) PublishDepths(ctx context.Context) {
	if r.reg == nil {
		return
	}
	jobs, err := r.db.JobQueueStats(ctx)
	if err != nil {
		r.log.Debug("could not read job queue depth", "err", err)
	}
	patch, perr := r.db.PatchQueueStats(ctx, time.Now())
	if perr != nil {
		r.log.Debug("could not read patch queue depth", "err", perr)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		publish(r.reg, metrics.JobQueueDepth, metrics.JobQueueOldest, "kind", jobs, r.kindsSeen())
	}
	if perr == nil {
		publish(r.reg, metrics.PatchQueueDepth, metrics.PatchQueueOldest, "", patch, nil)
	}
}

func (r *Runner) kindsSeen() []string {
	out := make([]string, 0, len(r.handlers))
	for k := range r.handlers {
		out = append(out, k)
	}
	return out
}

var queueStates = map[string][]string{
	"jobs":  {"queued", "running", "dead"},
	"patch": {"pending", "assigned", "downloading", "downloaded", "staged", "deferred", "installing"},
}

func publish(reg *metrics.Registry, depthName, oldestName, kindLabel string, stats []store.QueueStat, kinds []string) {
	type key struct{ kind, state string }
	seen := map[key]store.QueueStat{}
	for _, s := range stats {
		seen[key{s.Kind, s.State}] = s
	}
	queue := "patch"
	if kindLabel != "" {
		queue = "jobs"
		for _, s := range stats {
			kinds = append(kinds, s.Kind)
		}
	} else {
		kinds = []string{""}
	}
	oldest := map[string]float64{}
	done := map[key]bool{}
	for _, k := range kinds {
		for _, st := range queueStates[queue] {
			if done[key{k, st}] {
				continue
			}
			done[key{k, st}] = true
			labels := map[string]string{"state": st}
			if kindLabel != "" {
				labels[kindLabel] = k
			}
			s := seen[key{k, st}]
			reg.Gauge(depthName, "Queue depth by state.", labels, float64(s.Count))
			if st != "dead" && s.OldestSeconds > oldest[k] {
				oldest[k] = s.OldestSeconds
			}
		}
	}
	for k, v := range oldest {
		labels := map[string]string{}
		if kindLabel != "" {
			labels[kindLabel] = k
		}
		reg.Gauge(oldestName, "Age of the oldest entry still waiting or running, in seconds.", labels, v)
	}
	for _, k := range kinds {
		if _, ok := oldest[k]; !ok {
			labels := map[string]string{}
			if kindLabel != "" {
				labels[kindLabel] = k
			}
			reg.Gauge(oldestName, "Age of the oldest entry still waiting or running, in seconds.", labels, 0)
		}
	}
}
