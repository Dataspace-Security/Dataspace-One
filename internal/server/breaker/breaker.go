// Package breaker is a circuit breaker for the control plane's outbound
// integrations: SIEM destinations, ticketing systems, cloud connectors and
// the customer's key manager.
//
// # Why
//
// Every one of those calls already has a timeout and most have a retry. That
// is the right answer for one slow request and the wrong answer for a
// destination that has gone away: each caller waits out its full timeout,
// retries, and waits again, so a SIEM that is down for an hour costs an hour
// of worker goroutines parked on dead sockets, and the database connections
// those workers hold while they wait. A breaker notices the run of failures,
// stops sending for a short cool-down, and then lets one request through to
// find out whether the other side is back. Callers see a fast, explicit
// "open" error instead of a slow timeout, and the run of failures is visible
// in one place (Snapshot, the metrics, the platform health page) rather than
// as a scatter of timeouts across logs.
//
// # Keyed by integration kind and host
//
// One breaker per (kind, host): a dead Splunk at one customer must not stop
// deliveries to a healthy Splunk at another. The host never leaves this
// process in a metric label -- it is tenant configuration and a scrape is an
// unauthenticated infrastructure surface -- only the kind does, as a count of
// open breakers. The full list, hosts included, is on the platform operator
// plane and in the support bundle of a single-tenant deployment.
package breaker

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// State is where a breaker is.
type State string

const (
	// Closed: requests flow; failures are being counted.
	Closed State = "closed"
	// Open: requests are refused without being sent until the cool-down ends.
	Open State = "open"
	// HalfOpen: the cool-down ended; one trial request is allowed through and
	// its outcome decides between Closed and Open.
	HalfOpen State = "half_open"
)

// Defaults. Five consecutive failures is enough to rule out a single
// unlucky request and few enough that a dead destination is noticed within
// one or two worker passes; thirty seconds is short enough that a brief
// outage costs at most one extra delivery delay.
const (
	DefaultThreshold = 5
	DefaultCooldown  = 30 * time.Second
	// maxCooldown caps the doubling of the cool-down while a destination
	// keeps failing its trial requests.
	maxCooldown = 10 * time.Minute
)

// ErrOpen is returned without sending anything while a breaker is open.
var ErrOpen = errors.New("breaker: circuit open")

// Breaker is one circuit.
type Breaker struct {
	name, kind string

	mu          sync.Mutex
	state       State
	failures    int
	threshold   int
	baseCool    time.Duration
	cooldown    time.Duration
	openedAt    time.Time
	trialActive bool
	lastErr     string
	lastFailure time.Time
	lastSuccess time.Time
	opens       int64

	now func() time.Time
}

// Allow reports whether a request may be sent now. A caller that gets true
// must report the outcome with Success or Failure.
func (b *Breaker) Allow() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case Open:
		if b.now().Sub(b.openedAt) < b.cooldown {
			return fmt.Errorf("%w: %s (after %d consecutive failures; retrying after %s)",
				ErrOpen, b.name, b.failures, b.openedAt.Add(b.cooldown).Sub(b.now()).Round(time.Second))
		}
		b.state = HalfOpen
		b.trialActive = true
		return nil
	case HalfOpen:
		// One trial at a time: a burst of callers arriving as the cool-down
		// ends must not all hit a destination that may still be down.
		if b.trialActive {
			return fmt.Errorf("%w: %s (a trial request is in flight)", ErrOpen, b.name)
		}
		b.trialActive = true
		return nil
	}
	return nil
}

// Success records a request that reached the other side and was answered
// normally. It closes the circuit and resets the cool-down.
func (b *Breaker) Success() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state = Closed
	b.failures = 0
	b.trialActive = false
	b.cooldown = b.baseCool
	b.lastSuccess = b.now()
}

// Failure records a request that failed in a way a retry might fix. A failed
// trial reopens the circuit with twice the cool-down, up to maxCooldown.
func (b *Breaker) Failure(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	b.lastFailure = b.now()
	if err != nil {
		b.lastErr = truncate(err.Error(), 200)
	}
	switch b.state {
	case HalfOpen:
		b.trialActive = false
		b.cooldown = min(b.cooldown*2, maxCooldown)
		b.open()
	case Closed:
		if b.failures >= b.threshold {
			b.open()
		}
	}
}

func (b *Breaker) open() {
	b.state = Open
	b.openedAt = b.now()
	b.opens++
}

// Status is one breaker as the health surfaces show it.
type Status struct {
	Name                string     `json:"name"`
	Kind                string     `json:"kind"`
	State               State      `json:"state"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	Opens               int64      `json:"opens"`
	LastError           string     `json:"last_error,omitempty"`
	LastFailure         *time.Time `json:"last_failure,omitempty"`
	LastSuccess         *time.Time `json:"last_success,omitempty"`
	RetryAt             *time.Time `json:"retry_at,omitempty"`
}

func (b *Breaker) status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := Status{Name: b.name, Kind: b.kind, State: b.state, ConsecutiveFailures: b.failures,
		Opens: b.opens, LastError: b.lastErr}
	if !b.lastFailure.IsZero() {
		t := b.lastFailure
		st.LastFailure = &t
	}
	if !b.lastSuccess.IsZero() {
		t := b.lastSuccess
		st.LastSuccess = &t
	}
	if b.state == Open {
		t := b.openedAt.Add(b.cooldown)
		st.RetryAt = &t
	}
	return st
}

// Registry holds every breaker in the process.
type Registry struct {
	mu        sync.Mutex
	breakers  map[string]*Breaker
	threshold int
	cooldown  time.Duration
	now       func() time.Time
	metrics   *metrics.Registry
}

// New returns an empty registry with the default threshold and cool-down.
func New() *Registry {
	return &Registry{breakers: map[string]*Breaker{}, threshold: DefaultThreshold,
		cooldown: DefaultCooldown, now: time.Now}
}

// Default is the process-wide registry the integration packages use. A
// package-level value rather than an option threaded through every
// constructor because the breakers are a property of the process's view of
// the network, the same for every caller, and the integration packages build
// their HTTP clients deep inside code that has no options struct to carry it.
var Default = New()

// SetMetrics wires the registry to a metrics registry. Optional.
func (r *Registry) SetMetrics(m *metrics.Registry) {
	r.mu.Lock()
	r.metrics = m
	r.mu.Unlock()
}

// SetClock replaces the clock. Tests only.
func (r *Registry) SetClock(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	for _, b := range r.breakers {
		b.mu.Lock()
		b.now = now
		b.mu.Unlock()
	}
	r.mu.Unlock()
}

// SetPolicy changes the threshold and cool-down for breakers created after
// the call. Tests only, in practice.
func (r *Registry) SetPolicy(threshold int, cooldown time.Duration) {
	r.mu.Lock()
	if threshold > 0 {
		r.threshold = threshold
	}
	if cooldown > 0 {
		r.cooldown = cooldown
	}
	r.mu.Unlock()
}

// Get returns the breaker for one integration kind and host, creating it.
func (r *Registry) Get(kind, host string) *Breaker {
	name := kind + ":" + host
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.breakers[name]; ok {
		return b
	}
	now := r.now
	b := &Breaker{name: name, kind: kind, state: Closed, threshold: r.threshold,
		baseCool: r.cooldown, cooldown: r.cooldown, now: func() time.Time { return now() }}
	r.breakers[name] = b
	return b
}

// Snapshot lists every breaker, open ones first, then by name.
func (r *Registry) Snapshot() []Status {
	r.mu.Lock()
	list := make([]*Breaker, 0, len(r.breakers))
	for _, b := range r.breakers {
		list = append(list, b)
	}
	r.mu.Unlock()
	out := make([]Status, 0, len(list))
	for _, b := range list {
		out = append(out, b.status())
	}
	sort.Slice(out, func(i, j int) bool {
		oi, oj := out[i].State != Closed, out[j].State != Closed
		if oi != oj {
			return oi
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Publish writes the number of open breakers per kind to the metrics
// registry. Called on every state change through Transport and by the
// periodic health pass, so the gauge does not go stale.
func (r *Registry) Publish() {
	r.mu.Lock()
	m := r.metrics
	r.mu.Unlock()
	if m == nil {
		return
	}
	open := map[string]float64{}
	for _, st := range r.Snapshot() {
		if _, ok := open[st.Kind]; !ok {
			open[st.Kind] = 0
		}
		if st.State != Closed {
			open[st.Kind]++
		}
	}
	for kind, n := range open {
		m.Gauge(metrics.CircuitBreakersOpen, "Outbound integration circuit breakers not closed, per integration kind.",
			map[string]string{"kind": kind}, n)
	}
}

// Do runs fn under the breaker for (kind, host). fn's error counts as a
// failure when retryable reports true for it; any other error (a refusal,
// a bad request) is the other side answering and closes the circuit.
func (r *Registry) Do(kind, host string, retryable func(error) bool, fn func() error) error {
	b := r.Get(kind, host)
	if err := b.Allow(); err != nil {
		r.Publish()
		return err
	}
	err := fn()
	if err != nil && (retryable == nil || retryable(err)) {
		b.Failure(err)
	} else {
		b.Success()
	}
	r.Publish()
	return err
}

// Transport wraps an http.RoundTripper so every request goes through the
// breaker for (kind, request host). A transport error, a 5xx and a 429 count
// as failures; anything else is the destination answering and counts as a
// success, including a 4xx -- a bad credential is a configuration problem
// the breaker cannot help with and must not hide behind "open".
func (r *Registry) Transport(kind string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{reg: r, kind: kind, base: base}
}

type transport struct {
	reg  *Registry
	kind string
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	b := t.reg.Get(t.kind, req.URL.Host)
	if err := b.Allow(); err != nil {
		t.reg.Publish()
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	resp, err := t.base.RoundTrip(req)
	switch {
	case err != nil:
		// The caller cancelling is not the destination failing.
		if req.Context().Err() != nil {
			b.Success()
		} else {
			b.Failure(err)
		}
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		b.Failure(fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode))
	default:
		b.Success()
	}
	t.reg.Publish()
	return resp, err
}

// CloseIdleConnections passes through, so a client built on this transport
// can still release its pool.
func (t *transport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
