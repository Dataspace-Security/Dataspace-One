package lake

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/google/uuid"
)

var (
	// ErrLakeBackpressure means the in-memory buffer is full because the object
	// store is not keeping up (or is down). Mirror mode drops and counts; tiered
	// mode propagates it so the batch is not acknowledged and the agent retries.
	ErrLakeBackpressure = errors.New("lake: write buffer is full")
	// ErrLakeClosed means the sink has finished its shutdown drain.
	ErrLakeClosed = errors.New("lake: sink is closed")
)

// Options tune the sink. Zero values take the defaults documented per field.
type Options struct {
	// FlushBytes is the buffered size of one (tenant, hour) group at which it is
	// written. Default 8 MiB: large enough that an object-store PUT is not the
	// per-event cost, small enough to hold in memory per group.
	FlushBytes int
	// FlushAge is the longest a record waits before its group is written.
	// Default 30s.
	FlushAge time.Duration
	// Linger is the longest a group that has a durable waiter (tiered mode)
	// waits before it is written. Default 2s. Group commit: every batch that
	// arrives within the window shares one object, so tiered mode costs one PUT
	// per tenant-hour per couple of seconds, not one per batch.
	Linger time.Duration
	// MaxBufferBytes bounds all buffered, unwritten data. Default 256 MiB.
	MaxBufferBytes int
	// MaxAttempts is how many times one PUT is tried per flush. Default 3.
	MaxAttempts int
	// RetryBackoff is the first retry delay, doubled each attempt. Default 200ms.
	RetryBackoff time.Duration
	// DrainTimeout bounds the final flush on shutdown. Default 15s.
	DrainTimeout time.Duration

	// Residency, when set, is asked before a tenant's records are buffered
	// (F1). A tenant whose data-residency pin this deployment does not serve
	// is refused: mirror-mode records are dropped (the event row stays in
	// Postgres) and tiered-mode batches fail with the residency error.
	Residency interface {
		Check(ctx context.Context, tenant uuid.UUID) error
	}

	// Now is the clock; nil is time.Now. Tests inject a fake one.
	Now func() time.Time
	// Registry and Log may be nil.
	Registry *metrics.Registry
	Log      *slog.Logger
}

func (o *Options) defaults() {
	if o.FlushBytes <= 0 {
		o.FlushBytes = 8 << 20
	}
	if o.FlushAge <= 0 {
		o.FlushAge = 30 * time.Second
	}
	if o.Linger <= 0 {
		o.Linger = 2 * time.Second
	}
	if o.MaxBufferBytes <= 0 {
		o.MaxBufferBytes = 256 << 20
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 3
	}
	if o.RetryBackoff <= 0 {
		o.RetryBackoff = 200 * time.Millisecond
	}
	if o.DrainTimeout <= 0 {
		o.DrainTimeout = 15 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
}

type groupKey struct {
	tenant uuid.UUID
	hour   time.Time // UTC, truncated to the hour
}

type entry struct {
	rec  Record
	size int
	// durable entries belong to an AppendDurable call whose caller is waiting
	// for the outcome. They are never retained after a failed flush: the caller
	// is told, the agent resends, and keeping them would write them twice.
	durable bool
}

type group struct {
	key     groupKey
	entries []entry
	bytes   int
	first   time.Time
	waiters []chan error
}

// Sink buffers records and writes them to the object store as batched,
// compressed objects. It is safe for concurrent use.
type Sink struct {
	store objstore.Store
	node  string
	opt   Options

	mu     sync.Mutex
	groups map[groupKey]*group
	total  int // bytes buffered or in flight
	closed bool

	// wake nudges Run to flush early when a group reaches FlushBytes.
	wake chan struct{}
}

// NewSink builds a sink writing to store. node distinguishes the objects of
// concurrent replicas (it is part of the object name).
func NewSink(store objstore.Store, node string, opt Options) *Sink {
	opt.defaults()
	return &Sink{
		store:  store,
		node:   SanitizeNode(node),
		opt:    opt,
		groups: map[groupKey]*group{},
		wake:   make(chan struct{}, 1),
	}
}

func hourOf(t time.Time) time.Time { return t.UTC().Truncate(time.Hour) }

// Append buffers one record, best effort: the mirror-mode path. It never
// blocks on the object store. When the buffer is full the record is dropped,
// counted, and ErrLakeBackpressure returned (callers ignore it).
func (s *Sink) Append(tenant uuid.UUID, rec Record) error {
	if s.opt.Residency != nil {
		if err := s.opt.Residency.Check(context.Background(), tenant); err != nil {
			s.countDropped(1)
			return err
		}
	}
	e := entry{rec: rec, size: rec.approxSize()}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.countDropped(1)
		return ErrLakeClosed
	}
	if s.total+e.size > s.opt.MaxBufferBytes {
		s.mu.Unlock()
		s.countDropped(1)
		return ErrLakeBackpressure
	}
	g := s.groupLocked(tenant, rec)
	g.add(e)
	s.total += e.size
	full := g.bytes >= s.opt.FlushBytes
	total := s.total
	s.mu.Unlock()

	s.gauge(total)
	if full {
		s.nudge()
	}
	return nil
}

// AppendDurable buffers recs and returns only once the groups holding them have
// been written to the object store (or the write failed, or ctx ended): the
// tiered-mode path. Nothing is dropped on failure; the error is the caller's
// signal to leave the batch unacknowledged.
//
// A ctx that ends while waiting returns ctx.Err() but cannot recall records
// already buffered, so a retry may store them twice. The lake is at-least-once
// in tiered mode and readers that need uniqueness key on event_id.
func (s *Sink) AppendDurable(ctx context.Context, tenant uuid.UUID, recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	if s.opt.Residency != nil {
		if err := s.opt.Residency.Check(ctx, tenant); err != nil {
			return err
		}
	}
	sizes := make([]int, len(recs))
	need := 0
	for i, r := range recs {
		sizes[i] = r.approxSize()
		need += sizes[i]
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrLakeClosed
	}
	if s.total+need > s.opt.MaxBufferBytes {
		s.mu.Unlock()
		return ErrLakeBackpressure
	}
	waits := map[*group]chan error{}
	for i, r := range recs {
		g := s.groupLocked(tenant, r)
		g.add(entry{rec: r, size: sizes[i], durable: true})
		if _, ok := waits[g]; !ok {
			ch := make(chan error, 1)
			waits[g] = ch
			g.waiters = append(g.waiters, ch)
		}
	}
	s.total += need
	total := s.total
	s.mu.Unlock()

	s.gauge(total)
	s.nudge()

	var first error
	for _, ch := range waits {
		select {
		case err := <-ch:
			if err != nil && first == nil {
				first = err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return first
}

func (g *group) add(e entry) {
	g.entries = append(g.entries, e)
	g.bytes += e.size
}

// groupLocked returns the buffer group for a record, creating it. Caller holds mu.
func (s *Sink) groupLocked(tenant uuid.UUID, rec Record) *group {
	k := groupKey{tenant: tenant, hour: hourOf(rec.OccurredAt)}
	g, ok := s.groups[k]
	if !ok {
		g = &group{key: k, first: s.opt.Now()}
		s.groups[k] = g
	}
	return g
}

func (s *Sink) nudge() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run flushes until ctx ends, then drains what is buffered within DrainTimeout.
func (s *Sink) Run(ctx context.Context) {
	tick := s.opt.Linger / 2
	if tick <= 0 || tick > time.Second {
		tick = time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			s.drain()
			return
		case <-s.wake:
		case <-t.C:
		}
		s.FlushDue(ctx)
	}
}

// drain is the shutdown flush. It uses a fresh context because ctx is already
// cancelled; bounded so a dead object store cannot hold the process open.
func (s *Sink) drain() {
	dctx, cancel := context.WithTimeout(context.Background(), s.opt.DrainTimeout)
	defer cancel()
	s.Flush(dctx)

	s.mu.Lock()
	s.closed = true
	var lost int
	var waiters []chan error
	for k, g := range s.groups {
		lost += len(g.entries)
		s.total -= g.bytes
		waiters = append(waiters, g.waiters...)
		delete(s.groups, k)
	}
	total := s.total
	s.mu.Unlock()

	for _, ch := range waiters {
		ch <- ErrLakeClosed
	}
	if lost > 0 {
		s.countDropped(lost)
		s.opt.Log.Warn("lake: records still buffered at shutdown were dropped", "records", lost)
	}
	s.gauge(total)
}

// Flush writes every buffered group regardless of size or age.
func (s *Sink) Flush(ctx context.Context) { s.flush(ctx, false) }

// FlushDue writes the groups that reached FlushBytes, FlushAge, or (when a
// durable caller is waiting) Linger.
func (s *Sink) FlushDue(ctx context.Context) { s.flush(ctx, true) }

func (s *Sink) flush(ctx context.Context, onlyDue bool) {
	now := s.opt.Now()

	s.mu.Lock()
	var due []*group
	for k, g := range s.groups {
		if onlyDue {
			age := now.Sub(g.first)
			ready := g.bytes >= s.opt.FlushBytes ||
				age >= s.opt.FlushAge ||
				(len(g.waiters) > 0 && age >= s.opt.Linger)
			if !ready {
				continue
			}
		}
		due = append(due, g)
		// Detached: appends during the write open a fresh group for the same
		// key rather than racing this one.
		delete(s.groups, k)
	}
	s.mu.Unlock()

	for _, g := range due {
		s.writeGroup(ctx, g)
	}
}

// writeGroup encodes and uploads one group, then settles its waiters and the
// buffer accounting.
func (s *Sink) writeGroup(ctx context.Context, g *group) {
	body, n, encErr := encode(g.entries)
	var err error
	if encErr == nil && n > 0 {
		key := Key(g.key.tenant, g.key.hour, s.node)
		err = s.putWithRetry(ctx, key, body)
	}

	if err == nil && encErr == nil {
		if n > 0 {
			s.opt.Registry.Counter(metrics.LakeObjectsWritten,
				"Log-lake objects written.", nil, 1)
			s.opt.Registry.Counter(metrics.LakeBytesWritten,
				"Compressed bytes written to the log lake.", nil, float64(len(body)))
		}
		s.settle(g, nil, false)
		return
	}
	if err == nil {
		err = encErr
	}

	s.opt.Registry.Counter(metrics.LakeFlushErrors,
		"Log-lake object writes that failed after retries.", nil, 1)
	s.opt.Log.Warn("lake: flush failed", "tenant", g.key.tenant, "hour", g.key.hour, "err", err)
	s.settle(g, err, true)
}

// settle releases a written or failed group. On failure, durable entries are
// dropped (their caller is told and the agent resends) while best-effort
// entries go back into the buffer for the next flush; they are already counted
// against MaxBufferBytes, so the cap still bounds memory.
func (s *Sink) settle(g *group, err error, failed bool) {
	s.mu.Lock()
	lostOnClose := 0
	if !failed || s.closed {
		s.total -= g.bytes
		if failed {
			lostOnClose = len(g.entries)
		}
	} else {
		var keep []entry
		keepBytes := 0
		for _, e := range g.entries {
			if e.durable {
				s.total -= e.size
				continue
			}
			keep = append(keep, e)
			keepBytes += e.size
		}
		if len(keep) > 0 {
			ng, ok := s.groups[g.key]
			if !ok {
				// first is preserved so the retained records stay "old" and the
				// retry is not postponed by a whole FlushAge.
				ng = &group{key: g.key, first: g.first}
				s.groups[g.key] = ng
			}
			ng.entries = append(keep, ng.entries...)
			ng.bytes += keepBytes
		}
	}
	total := s.total
	s.mu.Unlock()

	for _, ch := range g.waiters {
		ch <- err
	}
	if lostOnClose > 0 {
		s.countDropped(lostOnClose)
	}
	s.gauge(total)
}

func (s *Sink) putWithRetry(ctx context.Context, key string, body []byte) error {
	var err error
	backoff := s.opt.RetryBackoff
	for attempt := 1; attempt <= s.opt.MaxAttempts; attempt++ {
		err = s.store.Put(ctx, key, bytes.NewReader(body), objstore.PutOptions{ContentType: ContentType})
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || attempt == s.opt.MaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lake: put %s: %w", key, err)
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return fmt.Errorf("lake: put %s: %w", key, err)
}

// encode writes entries as gzip NDJSON. A record that will not marshal is
// skipped rather than poisoning the whole object; n is how many were written.
func encode(entries []entry) (body []byte, n int, err error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	for _, e := range entries {
		if err := enc.Encode(e.rec); err != nil {
			continue
		}
		n++
	}
	if err := zw.Close(); err != nil {
		return nil, 0, fmt.Errorf("lake: compress: %w", err)
	}
	return buf.Bytes(), n, nil
}

func (s *Sink) countDropped(n int) {
	s.opt.Registry.Counter(metrics.LakeRecordsDropped,
		"Log-lake records dropped because the buffer was full or the sink shut down.",
		nil, float64(n))
}

func (s *Sink) gauge(total int) {
	s.opt.Registry.Gauge(metrics.LakeBufferedBytes,
		"Bytes buffered for the log lake and not yet written.", nil, float64(total))
}
