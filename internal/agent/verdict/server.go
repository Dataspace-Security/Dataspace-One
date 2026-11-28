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

// Decider turns an intercepted operation into a verdict. The decision loop
// implements it; the interface exists so this package can be tested without
// building a detection engine and a policy bundle behind it.
type Decider interface {
	Evaluate(collector.Observation) (Result, error)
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

	enrich func(Request) Request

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
	return &Server{
		decider: opt.Decider,
		log:     opt.Log,
		now:     opt.Now,
		budget:  opt.Budget,
		sem:     make(chan struct{}, MaxInFlight),

		failClosed: opt.FailClosed,
		enrich:     opt.Enrich,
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

		select {
		case s.sem <- struct{}{}:
		default:
			// Overloaded. Answer now rather than queue: a decision that arrives
			// after the shim's deadline is worse than no decision, because the
			// user waited for it.
			s.overloaded.Add(1)
			s.respond(conn, Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable})
			continue
		}

		go func(req Request) {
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
				done <- outcome{err: errors.New("verdict: decision panicked")}
			}
		}()
		// A copy: the select below still reads req after this goroutine is
		// abandoned on a timeout, so rewriting it in place would race.
		r := req
		if s.enrich != nil {
			r = s.enrich(r)
		}
		result, err := s.decider.Evaluate(ObservationOf(r))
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
		return Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonTimeout}

	case got := <-done:
		if got.err != nil {
			s.log.Warn("verdict evaluation failed; permitting", "err", got.err, "path", req.Path)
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
// does not apply the MaxInFlight bound; the caller owns that.
func (s *Server) Decide(ctx context.Context, req Request) Response {
	s.requests.Add(1)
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
		},
	}
}
