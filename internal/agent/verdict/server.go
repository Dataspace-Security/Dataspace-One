package verdict

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Timing.
//
// ShimDeadline is what the kernel enforces: ADR-0004 §2 gives the shim a hard
// five-second timeout on the round trip, after which it permits the operation
// regardless of what we are doing. It is declared here because the two numbers
// below are only meaningful relative to it.
//
// Budget is the shorter deadline we hold ourselves to. The gap matters. If we
// simply let the shim's deadline expire, the fail-open happens in the kernel,
// where the only trace of it is a counter the driver keeps -- no event, no
// incident, nothing in the console. Answering "allow" ourselves, early and on
// purpose, produces a recorded decision with a reason attached. A failure we
// can see is worth a great deal more than two extra seconds of trying.
const (
	ShimDeadline = 5 * time.Second
	Budget       = 2 * time.Second
)

// MaxInFlight bounds concurrent decisions.
//
// Past this, requests are permitted immediately rather than queued. Queuing
// them would convert an overloaded agent into stalled file I/O across the
// machine, which is the same outcome as a hang and arrives by a slower road: a
// sync client rewriting ten thousand files must not be able to make Explorer
// unresponsive.
const MaxInFlight = 64

// DefaultInspectBytes is how much of one file the engine will read to inspect
// it, when the embedder does not say otherwise. It mirrors the decision loop's
// own budget (internal/agent/decision); the two numbers must agree, which is
// why the agent passes its own configured value here rather than trusting this
// default.
const DefaultInspectBytes = 8 << 20

// DefaultMaxInflightBytes caps the total bytes of file content the engine may
// hold in memory at once, across every in-flight decision.
//
// The verdict cache and the OCR runner are each bounded on their own; the one
// dimension that is not is concurrency, and without this cap the engine's
// worst case is MaxInFlight full-size inspections -- 64 files at 8 MiB of
// content plus 8 MiB of extracted text each, a gigabyte -- which hands the
// OOM killer the excuse to take the agent down. That costs the machine its
// protection and the very telemetry that would say so, on top of the 250 MB
// process ceiling in ARCHITECTURE.md §7 that the agent is required to stay
// under.
//
// Each in-flight decision charges the content it will hold, min(request size,
// inspect budget); the extracted text adds at most one more inspect budget
// per decision, so what the cap actually bounds is twice the charged total.
// The default is six times the 8 MiB inspect budget: at most six full-size
// inspections in flight, ~96 MiB of held content at the default, leaving
// more than half the ceiling for the spool, the verdict cache, the OCR
// runner and the working set. A request that would push the total past the
// cap is answered allow, without a decision, and counted into Overloaded --
// the same answer and the same counter as a saturated queue, so the
// visibility chain built on that counter (heartbeat, daily critical alert,
// the ring's promotion gate, the Overview tile) sees memory-driven shedding
// exactly as it sees queue-driven overload.
const DefaultMaxInflightBytes = 6 * DefaultInspectBytes

// Decider turns an intercepted operation into a verdict. The decision loop
// implements it; the interface exists so this package can be tested without
// building a detection engine and a policy bundle behind it.
//
// The context is the Server's budgeted decision context: a decider that
// records what it decided at answer time can compare its own deadline with
// ctx and say "this decision finished after the channel already answered
// allow" instead of reporting a block that did not happen.
type Decider interface {
	Evaluate(ctx context.Context, obs collector.Observation) (Result, error)
}

// Result is what the decider concluded.
type Result struct {
	Verdict policy.Verdict
	// Applied reports whether enforcement should act. False in monitor mode and
	// while the kill switch is thrown, in both of which the verdict is still
	// computed and recorded.
	Applied bool
	// Suppressed distinguishes "we chose not to enforce" from "we could not
	// decide", which are different facts to find in an incident timeline.
	Suppressed bool
}

// Stats are the counters the heartbeat reports.
//
// Timeouts is a promotion gate for staged rollout (ADR-0004 §3): a build whose
// shim stops getting answers is failing open, which means protection is off on
// every endpoint that took it while everything outwardly looks healthy.
type Stats struct {
	Requests   int64
	Denied     int64
	Timeouts   int64
	Overloaded int64
	Panics     int64
	Malformed  int64
	// FailClosedDenied counts denies issued because the budget expired under an
	// applicable fail-closed policy. Appended last so positional readers of
	// Stats keep working.
	FailClosedDenied int64
	// FailOpen counts every operation answered allow without a decision:
	// queue or byte-budget overload, budget expiry, an evaluation error or a
	// panic (DLP-4). The fail-open stays -- never slowing the machine is the
	// product rule -- but each one is now evidence rather than nothing.
	// Errors is the evaluation-error share of it, which no other counter
	// held.
	FailOpen int64
	Errors   int64
}

// Server answers verdict requests from the kernel shim.
type Server struct {
	decider Decider
	log     *slog.Logger
	now     func() time.Time
	budget  time.Duration

	sem chan struct{}

	requests   atomic.Int64
	denied     atomic.Int64
	timeouts   atomic.Int64
	overloaded atomic.Int64
	panics     atomic.Int64
	malformed  atomic.Int64

	failClosed       func(Request) bool
	failClosedDenied atomic.Int64

	// failOpen and evalErrors, see Stats (DLP-4).
	failOpen   atomic.Int64
	evalErrors atomic.Int64

	enrich func(Request) Request

	// inspectBytes is the decision loop's content budget, for charging each
	// in-flight decision: it will read up to that much and hold that much
	// extracted text alongside it. The engine holds nothing else that grows
	// with load.
	inspectBytes int64
	// maxInflightBytes is the total content the engine may hold in flight at
	// once; a request that would push the total past it is shed, see admit.
	maxInflightBytes int64
	// inflightBytes is what is charged right now, one entry per in-flight
	// decision. It is the deterministic part of the 250 MB process ceiling
	// in ARCHITECTURE.md §7: the held memory scales with this number, so
	// capping it caps the engine.
	inflightBytes atomic.Int64
	// inflightSheds counts byte-budget sheds since the last log line, so a
	// sustained shed logs a handful of lines rather than one per request.
	inflightSheds atomic.Int64

	// active is how many shim connections are open right now.
	//
	// Live count rather than "has one ever connected", because the question the
	// fleet health signal is asking is whether this endpoint is currently
	// protected. A driver that attached at boot and died an hour ago is the
	// case that matters, and a latch would report it as healthy forever.
	active atomic.Int64
}

type Options struct {
	Decider Decider
	Log     *slog.Logger
	// Budget overrides the default decision deadline. Tests use it; a
	// deployment should not.
	Budget time.Duration
	Now    func() time.Time
	// FailClosed, when set, is consulted ONLY when the decision budget expires.
	// Returning true turns that expiry into a deny (ReasonFailClosed); nil, or
	// false, keeps the fail-open default. It is never consulted for a decider
	// error, a panic, overload, a malformed frame or a suppressed verdict.
	FailClosed func(Request) bool
	// Enrich, when set, rewrites a decoded request before it is evaluated:
	// the kernel reports facts in its own vocabulary (an NT device path, a
	// numeric uid) and user mode turns them into the ones policy is written
	// in (a drive-letter path, an account name). It runs inside the decision
	// budget and under the same panic containment as the decider, so a slow
	// directory lookup costs a timeout-allow, never a hang. PlatformEnrich
	// returns the production function for this OS.
	Enrich func(Request) Request
	// InspectBytes is the decision loop's content budget -- the loop's own
	// MaxInspectBytes, so the engine and the loop charge what will in fact
	// be held: a file read of at most that many bytes, and the extracted
	// text that comes out of it. Zero means DefaultInspectBytes.
	InspectBytes int64
	// MaxInflightBytes caps the total content the engine may hold in flight
	// at once, see DefaultMaxInflightBytes. A request that would push the
	// total past the cap is answered allow + ReasonUnavailable, without a
	// decision, and counted into Overloaded, so the visibility chain built
	// on that counter (heartbeat, daily critical alert, the ring's
	// promotion gate, the Overview tile) sees the engine shedding for
	// memory exactly as it sees it shedding for a saturated queue. Zero
	// means DefaultMaxInflightBytes.
	MaxInflightBytes int64
}

func New(opt Options) *Server {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Budget <= 0 {
		opt.Budget = Budget
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	inspectBytes := opt.InspectBytes
	if inspectBytes <= 0 {
		inspectBytes = DefaultInspectBytes
	}
	maxInflightBytes := opt.MaxInflightBytes
	if maxInflightBytes <= 0 {
		maxInflightBytes = DefaultMaxInflightBytes
	}
	return &Server{
		decider:          opt.Decider,
		log:              opt.Log,
		now:              opt.Now,
		budget:           opt.Budget,
		inspectBytes:     inspectBytes,
		maxInflightBytes: maxInflightBytes,
		sem:              make(chan struct{}, MaxInFlight),

		failClosed: opt.FailClosed,
		enrich:     opt.Enrich,
	}
}

// admit charges a request's expected held content against the engine's byte
// budget and returns the release to run when the decision finishes. When the
// charge would push the total past maxInflightBytes it returns false: the
// request is shed, answered allow without a decision, and counted into
// Overloaded like any other fail-open.
//
// The charge is min(request size, inspect budget): that is the content the
// decision will read, and the extracted text it produces adds at most one
// more inspect budget's worth, which the cap's headroom reserves. A request
// that names nothing (size unknown, or an inline channel that carries no
// file) charges nothing and is never shed.
func (s *Server) admit(req Request) (release func(), ok bool) {
	charge := req.Size
	if charge > s.inspectBytes {
		charge = s.inspectBytes
	}
	if charge <= 0 {
		return func() {}, true
	}
	for {
		cur := s.inflightBytes.Load()
		if cur+charge > s.maxInflightBytes {
			n := s.inflightSheds.Add(1)
			// First shed, then every hundredth: a sustained shed is a
			// handful of log lines, not one per request.
			if n == 1 || n%100 == 0 {
				s.log.Warn("decision engine at its content budget; permitting without deciding",
					"inflight_bytes", cur, "budget", s.maxInflightBytes, "sheds", n)
			}
			return nil, false
		}
		if s.inflightBytes.CompareAndSwap(cur, cur+charge) {
			return func() { s.inflightBytes.Add(-charge) }, true
		}
	}
}

func (s *Server) Stats() Stats {
	return Stats{
		Requests:   s.requests.Load(),
		Denied:     s.denied.Load(),
		Timeouts:   s.timeouts.Load(),
		Overloaded: s.overloaded.Load(),
		Panics:     s.panics.Load(),
		Malformed:  s.malformed.Load(),

		FailClosedDenied: s.failClosedDenied.Load(),
		FailOpen:         s.failOpen.Load(),
		Errors:           s.evalErrors.Load(),
	}
}

// failedOpen records one operation permitted without a decision (DLP-4).
//
// Logged first and then every hundredth, like the byte-budget shed in admit:
// an overload storm is exactly when one line per request would itself slow
// the machine. The count rides the heartbeat as verdict_fail_open.
func (s *Server) failedOpen(why string, req Request) {
	n := s.failOpen.Add(1)
	if n == 1 || n%100 == 0 {
		s.log.Warn("verdict permitted without a decision",
			"why", why, "path", req.Path, "fail_opens", n)
	}
}

// ShimAttached reports whether a shim is connected right now. Monitor-mode
// agents have no driver at all, and claiming a healthy shim when there is none
// would make the fleet health signal useless -- it is a promotion gate.
func (s *Server) ShimAttached() bool { return s.active.Load() > 0 }

// Serve accepts shim connections until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.active.Add(1)

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.active.Add(-1)
			s.serveConn(ctx, conn)
		}()
	}
}

// serveConn handles one shim connection until it closes.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	// A panic here must not take the process down. The agent crashing is the
	// machine losing protection *and* the telemetry that would say so.
	defer func() {
		if v := recover(); v != nil {
			s.panics.Add(1)
			s.log.Error("verdict connection panicked", "panic", v)
		}
	}()

	for {
		if ctx.Err() != nil {
			return
		}

		req, err := DecodeRequest(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			// We could not understand the frame, so we cannot answer this
			// request -- and we can no longer trust our position in the stream
			// either. Close the connection: the shim reconnects and, until it
			// does, permits everything, which is the correct stance for a pair
			// that cannot talk to each other.
			s.malformed.Add(1)
			s.log.Warn("malformed verdict request; dropping the connection", "err", err)
			return
		}

		s.requests.Add(1)

		// Two admission checks, and both fail open: the queue, because
		// queueing past it stalls file I/O across the machine; the byte
		// budget, because the held content is what can take the process past
		// the ceiling ARCHITECTURE.md §7 sets. Shedding answers allow without
		// a decision and is counted into Overloaded, the counter the fleet's
		// visibility chain already reads.
		select {
		case s.sem <- struct{}{}:
		default:
			s.overloaded.Add(1)
			s.failedOpen("queue full", req)
			s.respond(conn, Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable})
			continue
		}
		release, ok := s.admit(req)
		if !ok {
			<-s.sem
			s.overloaded.Add(1)
			s.failedOpen("content budget", req)
			s.respond(conn, Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable})
			continue
		}

		go func(req Request) {
			defer release()
			defer func() { <-s.sem }()
			s.respond(conn, s.decide(ctx, req))
		}(req)
	}
}

// respond writes one answer.
//
// No lock. EncodeResponse emits a response in a single Write, and net.Conn
// documents that concurrent method calls are safe -- every implementation
// serialises an individual write internally. That invariant is what keeps
// concurrent decisions from interleaving half-frames on a shared connection,
// and a desynchronised shim is not recoverable without a reboot, so
// TestResponseIsASingleWrite guards it directly rather than leaving it to a
// mutex that no transport we have can be made to need.
func (s *Server) respond(w io.Writer, resp Response) {
	if resp.Decision == DecisionDeny {
		s.denied.Add(1)
	}
	if err := EncodeResponse(w, resp); err != nil {
		s.log.Warn("could not answer the shim", "err", err, "request", resp.ID)
	}
}

// decide evaluates one request within the budget.
//
// Every path out of this function that is not a clean policy decision returns
// DecisionAllow. That is the whole contract, and it is why the function is
// written as one place rather than spread across the caller.
func (s *Server) decide(ctx context.Context, req Request) Response {
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()

	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)

	go func() {
		defer func() {
			if v := recover(); v != nil {
				// The decision path parses attacker-influenced content. It is
				// where a panic is most likely and least acceptable.
				s.panics.Add(1)
				s.log.Error("verdict decision panicked", "panic", v, "path", req.Path)
				done <- outcome{err: errDecisionPanicked}
			}
		}()
		// A copy: the select below still reads req after this goroutine is
		// abandoned on a timeout, so rewriting it in place would race.
		r := req
		if s.enrich != nil {
			r = s.enrich(r)
		}
		// ctx carries the budget: a decider that still finishes after it
		// expired is a late answer to an operation the channel already let
		// through, and records itself as such.
		result, err := s.decider.Evaluate(ctx, ObservationOf(r))
		done <- outcome{result: result, err: err}
	}()

	select {
	case <-ctx.Done():
		// Our own deadline, not the shim's. The goroutine above is left to
		// finish and write to a buffered channel nobody reads, so a slow
		// inspection costs one goroutine rather than a leak.
		s.timeouts.Add(1)

		// The one place a fail-closed policy may turn the budget expiry into a
		// deny (ADR-0004 control 2). Only a real deadline counts, not a parent
		// cancellation on shutdown, and a hook that panics answers allow.
		if ctx.Err() == context.DeadlineExceeded && s.shouldFailClosed(req) {
			s.failClosedDenied.Add(1)
			s.log.Warn("verdict budget exceeded; denying (fail-closed policy)",
				"path", req.Path, "budget", s.budget)
			return Response{ID: req.ID, Decision: DecisionDeny, Reason: ReasonFailClosed}
		}

		s.log.Warn("verdict budget exceeded; permitting",
			"path", req.Path, "budget", s.budget)
		s.failOpen.Add(1)
		return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonTimeout}

	case got := <-done:
		if got.err != nil {
			s.log.Warn("verdict evaluation failed; permitting", "err", got.err, "path", req.Path)
			// DLP-4: a panic arrives here too, already counted in panics.
			if !errors.Is(got.err, errDecisionPanicked) {
				s.evalErrors.Add(1)
			}
			s.failOpen.Add(1)
			return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable}
		}

		switch {
		case got.result.Suppressed:
			return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonSuppressed}
		case got.result.Applied && blocks(got.result.Verdict):
			return Response{ID: req.ID, Decision: DecisionDeny, Reason: ReasonPolicyDeny}
		default:
			return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonPolicyAllow}
		}
	}
}

var errDecisionPanicked = errors.New("verdict: decision panicked")

// blocks reports whether a verdict stops the operation in the kernel.
//
// Warn and justify do not: both permit the operation and hand the user
// experience to the service, which is why the shim is never told about them.
// Quarantine stops the operation and records it; it keeps no copy of the
// file, so to the kernel it is a deny exactly like block.
func blocks(v policy.Verdict) bool { return v.Blocks() }

// shouldFailClosed consults the optional fail-closed hook. Any panic in it is
// contained and answers false, so the hook can never make the deny path less
// safe than the allow it replaces.
func (s *Server) shouldFailClosed(req Request) (deny bool) {
	if s.failClosed == nil {
		return false
	}
	defer func() {
		if v := recover(); v != nil {
			s.panics.Add(1)
			s.log.Error("fail-closed hook panicked; permitting", "panic", v)
			deny = false
		}
	}()
	return s.failClosed(req)
}

// Decide evaluates one request within the budget, exactly as the socket path
// does. Exported for in-process shims (the Linux fanotify enforcer) that
// reuse the Decider, the budget and the counters without a wire protocol. It
// does not apply the MaxInFlight bound; the caller owns that. The engine's
// content byte budget is process-wide, though: one decider, one held memory,
// so a request the enforcer drives is charged against the same cap and shed
// the same way (allow, counted into Overloaded).
func (s *Server) Decide(ctx context.Context, req Request) Response {
	s.requests.Add(1)
	release, ok := s.admit(req)
	if !ok {
		s.overloaded.Add(1)
		s.failedOpen("content budget", req)
		return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable}
	}
	defer release()
	resp := s.decide(ctx, req)
	if resp.Decision == DecisionDeny {
		s.denied.Add(1)
	}
	return resp
}

// RegisterShim marks a non-socket shim as attached and returns an idempotent
// release. This is how an in-process shim such as the fanotify enforcer makes
// ShimAttached truthful: call it only once the shim is live, and release it
// when the shim stops.
func (s *Server) RegisterShim() (release func()) {
	s.active.Add(1)
	var once sync.Once
	return func() { once.Do(func() { s.active.Add(-1) }) }
}

// ObservationOf maps a shim request onto the type the decision loop already
// speaks, so enforcement and monitoring run the identical evaluator. Two code
// paths that could disagree about what a policy means is the defect this
// avoids -- and it is what makes monitor-mode results predictive of what
// enforcement will do, which is the whole premise of ADR-0002.
func ObservationOf(req Request) collector.Observation {
	return collector.Observation{
		Channel:    req.Channel,
		Operation:  req.Operation,
		OccurredAt: time.Now().UTC(),
		// The kernel shim, or the Linux fanotify enforcer standing in for it:
		// the synchronous verdict channel either way.
		Source: "shim",
		Actor: collector.Actor{
			User:    req.User,
			Process: req.Process,
			SID:     req.SID,
		},
		Object: collector.Object{
			Path: req.Path,
			Size: req.Size,
		},
		Destination: collector.Destination{
			Kind:      req.DestKind,
			Volume:    req.DestVolume,
			Serial:    req.DestSerial,
			USBVID:    req.DestVID,
			USBPID:    req.DestPID,
			Encrypted: req.DestEncrypted,
			Domain:    req.DestDomain,
		},
	}
}
