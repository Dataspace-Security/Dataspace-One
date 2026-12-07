package verdict_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/policy"
)

// deciderFunc adapts a function to the Decider interface.
type deciderFunc func(collector.Observation) (verdict.Result, error)

func (f deciderFunc) Evaluate(_ context.Context, obs collector.Observation) (verdict.Result, error) {
	return f(obs)
}

// blockAll is the decider a policy that stops everything would produce.
func blockAll() deciderFunc {
	return func(collector.Observation) (verdict.Result, error) {
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	}
}

type harness struct {
	server *verdict.Server
	conn   net.Conn
	cancel context.CancelFunc
}

// start runs a server on a loopback listener and dials it, standing in for the
// kernel shim. The transport is TCP rather than a named pipe because the pipe is
// Windows-only and nothing about these guarantees depends on which transport
// carries the bytes.
func start(t *testing.T, d verdict.Decider, budget time.Duration) *harness {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := verdict.New(verdict.Options{
		Decider: d,
		Budget:  budget,
		Log:     slog.New(slog.DiscardHandler),
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}

	t.Cleanup(func() {
		conn.Close()
		cancel()
		<-done
	})

	return &harness{server: srv, conn: conn, cancel: cancel}
}

// ask sends one request and waits for its answer.
func (h *harness) ask(t *testing.T, req verdict.Request) verdict.Response {
	t.Helper()
	if err := verdict.EncodeRequest(h.conn, req); err != nil {
		t.Fatalf("encode: %v", err)
	}
	_ = h.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := verdict.DecodeResponse(h.conn)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

func usbCopy(id uint64) verdict.Request {
	return verdict.Request{
		ID: id, PID: 4242, SID: "S-1-5-21-1",
		Channel: collector.ChannelUSB, Operation: collector.OpCopy,
		User: "BANK\\priya", Process: "explorer.exe",
		Path: `C:\Users\priya\customers.csv`, Size: 4096,
		DestKind: "removable", DestVolume: "E:", DestSerial: "4C530001",
	}
}

// --- The one thing that must work ------------------------------------------

func TestBlockingPolicyDenies(t *testing.T) {
	h := start(t, blockAll(), verdict.Budget)

	resp := h.ask(t, usbCopy(1))
	if resp.Decision != verdict.DecisionDeny {
		t.Errorf("decision = %d, want deny", resp.Decision)
	}
	if resp.Reason != verdict.ReasonPolicyDeny {
		t.Errorf("reason = %d, want ReasonPolicyDeny", resp.Reason)
	}
	if resp.ID != 1 {
		t.Errorf("id = %d, want the request's id echoed back", resp.ID)
	}
}

// --- Every way this can fail, it fails open --------------------------------

// TestBudgetExceededPermits is the guarantee the whole package exists for.
//
// The agent holding a file operation open is the whole machine stalling. When
// we cannot decide in time we permit, and we do it on our own deadline rather
// The decider is handed the channel's budgeted context. That is what lets a
// recording decider tell "my evaluation finished in time" from "the channel
// already answered allow and I am late": on the late path the same context
// reports DeadlineExceeded, which is how the recorded event learns that the
// block it computed never happened (protocol.AnsweredByTimeout).
func TestDeciderSeesTheBudget(t *testing.T) {
	type probe struct {
		hasDeadline bool
		err         error // ctx.Err() at the moment of evaluation
	}
	p := probe{}
	spy := deciderFuncWithCtx(func(ctx context.Context, obs collector.Observation) (verdict.Result, error) {
		_, p.hasDeadline = ctx.Deadline()
		p.err = ctx.Err()
		return verdict.Result{Verdict: policy.Allow}, nil
	})

	h := start(t, spy, verdict.Budget)
	resp := h.ask(t, usbCopy(9001))
	if resp.Decision != verdict.DecisionAllow {
		t.Fatalf("decision = %d, want allow", resp.Decision)
	}
	if !p.hasDeadline {
		t.Error("the decider's context does not carry the channel's decision budget; " +
			"a recording decider cannot detect a fail-open timeout")
	}
	if p.err != nil {
		t.Errorf("in-time answer saw ctx.Err() = %v, want nil", p.err)
	}

	// The late case: the decider still running when the budget expires sees
	// DeadlineExceeded on the very context the server handed it.
	late := make(chan struct{})
	fin := make(chan probe, 1)
	slow := deciderFuncWithCtx(func(ctx context.Context, obs collector.Observation) (verdict.Result, error) {
		<-late
		_, hasDeadline := ctx.Deadline()
		fin <- probe{hasDeadline: hasDeadline, err: ctx.Err()}
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	})
	h2 := start(t, slow, 50*time.Millisecond)
	resp2 := h2.ask(t, usbCopy(9002))
	if resp2.Decision != verdict.DecisionAllow || resp2.Reason != verdict.ReasonTimeout {
		t.Fatalf("late decision = %d/%d, want allow on timeout", resp2.Decision, resp2.Reason)
	}
	// Release the late decider; the server abandoned it on the timeout but
	// the evaluation itself still runs to completion and reports the ctx it
	// was handed.
	close(late)
	got := <-fin
	if !got.hasDeadline {
		t.Error("late decider's context does not carry the channel's decision budget")
	}
	if got.err != context.DeadlineExceeded {
		t.Errorf("late decider saw ctx.Err() = %v, want DeadlineExceeded; this is the signal "+
			"the recording decider uses to mark AnsweredByTimeout", got.err)
	}
}

// deciderFuncWithCtx is the deciderFunc above, with the context kept: the
// production decider (shim.go) reads it at record time.
type deciderFuncWithCtx func(ctx context.Context, obs collector.Observation) (verdict.Result, error)

func (f deciderFuncWithCtx) Evaluate(ctx context.Context, obs collector.Observation) (verdict.Result, error) {
	return f(ctx, obs)
}

// than letting the shim's harder one expire -- so the fail-open is a recorded
// decision with a reason rather than a number in a driver nobody can see.
func TestBudgetExceededPermits(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	slow := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		<-release
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	})
	h := start(t, slow, 50*time.Millisecond)

	start := time.Now()
	resp := h.ask(t, usbCopy(2))
	elapsed := time.Since(start)

	if resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow — a stalled decision must not stop the operation", resp.Decision)
	}
	if resp.Reason != verdict.ReasonTimeout {
		t.Errorf("reason = %d, want ReasonTimeout", resp.Reason)
	}
	if elapsed > verdict.ShimDeadline {
		t.Errorf("answered after %s, past the shim's own %s deadline — the point of "+
			"our budget is to answer first", elapsed, verdict.ShimDeadline)
	}
	if got := h.server.Stats().Timeouts; got != 1 {
		t.Errorf("timeouts = %d, want 1 — this counter gates staged rollout, so it has to move", got)
	}
	if got := h.server.Stats().FailOpen; got != 1 {
		t.Errorf("fail-opens = %d, want 1 (DLP-4)", got)
	}
}

// TestPanickingDeciderPermits. The decision path parses attacker-influenced
// content; it is where a panic is most likely and least acceptable.
func TestPanickingDeciderPermits(t *testing.T) {
	boom := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		panic("malformed archive header")
	})
	h := start(t, boom, verdict.Budget)

	resp := h.ask(t, usbCopy(3))
	if resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow after a panic", resp.Decision)
	}
	if resp.Reason != verdict.ReasonUnavailable {
		t.Errorf("reason = %d, want ReasonUnavailable", resp.Reason)
	}
	if got := h.server.Stats().Panics; got != 1 {
		t.Errorf("panics = %d, want 1", got)
	}
	if st := h.server.Stats(); st.FailOpen != 1 || st.Errors != 0 {
		t.Errorf("fail-opens = %d errors = %d, want 1 and 0: a panic is a fail-open, not an evaluation error", st.FailOpen, st.Errors)
	}

	// And the server is still serving. A panic that silently killed the
	// connection would leave the machine unprotected until someone noticed.
	if resp := h.ask(t, usbCopy(4)); resp.ID != 4 {
		t.Errorf("server stopped answering after a panic (got id %d)", resp.ID)
	}
}

func TestDeciderErrorPermits(t *testing.T) {
	broken := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		return verdict.Result{}, errors.New("policy cache is empty")
	})
	h := start(t, broken, verdict.Budget)

	resp := h.ask(t, usbCopy(5))
	if resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonUnavailable {
		t.Errorf("decision = %d reason = %d, want allow/unavailable", resp.Decision, resp.Reason)
	}
	// DLP-4: the fail-open stays, and leaves a count behind.
	if st := h.server.Stats(); st.Errors != 1 || st.FailOpen != 1 {
		t.Errorf("errors = %d fail-opens = %d, want 1 and 1", st.Errors, st.FailOpen)
	}
}

// TestOverloadPermitsImmediately. Queueing past the budget converts an
// overloaded agent into stalled file I/O across the machine, which is a hang
// reached by a slower road.
func TestOverloadPermitsImmediately(t *testing.T) {
	release := make(chan struct{})
	var inFlight sync.WaitGroup

	blocked := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		inFlight.Done()
		<-release
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	})
	h := start(t, blocked, 10*time.Second)
	defer close(release)

	// Fill every worker slot and wait until they are all genuinely occupied,
	// rather than assuming they are.
	inFlight.Add(verdict.MaxInFlight)
	for i := 0; i < verdict.MaxInFlight; i++ {
		if err := verdict.EncodeRequest(h.conn, usbCopy(uint64(100+i))); err != nil {
			t.Fatal(err)
		}
	}
	inFlight.Wait()

	// The next one has nowhere to go.
	resp := h.ask(t, usbCopy(999))
	if resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow when every worker is busy", resp.Decision)
	}
	if resp.Reason != verdict.ReasonUnavailable {
		t.Errorf("reason = %d, want ReasonUnavailable", resp.Reason)
	}
	if resp.ID != 999 {
		t.Errorf("id = %d, want 999 — the overflow answer must be the one we asked about", resp.ID)
	}
	if got := h.server.Stats().Overloaded; got != 1 {
		t.Errorf("overloaded = %d, want 1", got)
	}
	if got := h.server.Stats().FailOpen; got != 1 {
		t.Errorf("fail-opens = %d, want 1 (DLP-4)", got)
	}
}

// startOpts runs a server with the options given, standing in for the kernel
// shim the way start does.
func startOpts(t *testing.T, opts verdict.Options) *harness {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := verdict.New(opts)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}

	t.Cleanup(func() {
		conn.Close()
		cancel()
		<-done
	})

	return &harness{server: srv, conn: conn, cancel: cancel}
}

// holdingDecider blocks every admitted decision until release is closed, so a
// test can hold the engine's content byte budget full and watch what the next
// request does.
type holdingDecider struct {
	entered chan struct{}
	release chan struct{}
}

func (h *holdingDecider) Evaluate(_ context.Context, obs collector.Observation) (verdict.Result, error) {
	// A request that names content holds the decider until release; one that
	// names none (zero size) is answered at once, so a test can pair a held
	// heavy request with a tiny one.
	if obs.Object.Size > 0 {
		h.entered <- struct{}{}
		<-h.release
	}
	return verdict.Result{Verdict: policy.Block, Applied: true}, nil
}

// TestContentBudgetShedsWhenSaturated. The one unbounded dimension the engine
// holds is concurrency: MaxInFlight decisions, each reading up to the inspect
// budget and its extracted text, is a gigabyte at the defaults -- the OOM
// killer's excuse, and the 250 MB ceiling in ARCHITECTURE.md §7 is a hard
// requirement. The byte budget bounds it; a request that would push the total
// past the cap is answered allow, without a decision, and counted into
// Overloaded, the counter the fleet's visibility chain already reads.
func TestContentBudgetShedsWhenSaturated(t *testing.T) {
	inspect := int64(1 << 20)
	budget := 3 * inspect

	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	dec := &holdingDecider{entered: entered, release: release}

	srv := verdict.New(verdict.Options{
		Decider:          dec,
		InspectBytes:     inspect,
		MaxInflightBytes: budget,
		Log:              slog.New(slog.DiscardHandler),
	})

	big := func(id uint64) verdict.Request {
		r := usbCopy(id)
		r.Size = 100 << 20 // far past inspect; the charge clamps to it
		return r
	}

	// Three full-size inspections in flight charge exactly the budget.
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			_ = srv.Decide(context.Background(), big(id))
		}(uint64(i))
	}
	for i := 0; i < 3; i++ {
		<-entered
	}

	// A fourth would exceed it, so it is shed rather than decided.
	if resp := srv.Decide(context.Background(), big(99)); resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonUnavailable {
		t.Fatalf("fourth = %+v, want allow + ReasonUnavailable (shed)", resp)
	}
	if got := srv.Stats().Overloaded; got != 1 {
		t.Errorf("overloaded = %d, want 1", got)
	}

	// Let the held inspections finish; the budget frees and the same request is
	// decided again rather than shed.
	close(release)
	wg.Wait()
	if resp := srv.Decide(context.Background(), big(100)); resp.Decision != verdict.DecisionDeny {
		t.Fatalf("after release = %+v, want the decider's block", resp)
	}
	if got := srv.Stats().Overloaded; got != 1 {
		t.Errorf("overloaded = %d, want 1 (no new shed)", got)
	}
}

// TestSocketPathShedsTheSameWay. The wire path acquires the queue slot and
// the byte charge together, so a shed on the socket must release both: the
// two held inspections fill the budget, and the third that arrives over the
// same connection is answered allow without a decision.
func TestSocketPathShedsTheSameWay(t *testing.T) {
	inspect := int64(1 << 20)
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	dec := &holdingDecider{entered: entered, release: release}

	h := startOpts(t, verdict.Options{
		Decider:          dec,
		InspectBytes:     inspect,
		MaxInflightBytes: 2 * inspect,
		Budget:           10 * time.Second,
		Log:              slog.New(slog.DiscardHandler),
	})

	big := func(id uint64) verdict.Request {
		r := usbCopy(id)
		r.Size = 100 << 20
		return r
	}

	// Two held inspections fill the budget.
	if err := verdict.EncodeRequest(h.conn, big(1)); err != nil {
		t.Fatal(err)
	}
	<-entered
	if err := verdict.EncodeRequest(h.conn, big(2)); err != nil {
		t.Fatal(err)
	}
	<-entered

	// The third request would exceed it, so the engine answers it without
	// deciding. The two held responses cannot have been written yet, so the
	// shed is the next frame on the connection.
	if err := verdict.EncodeRequest(h.conn, big(3)); err != nil {
		t.Fatal(err)
	}
	_ = h.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := verdict.DecodeResponse(h.conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != 3 {
		t.Fatalf("first response is id %d, want 3, the shed", resp.ID)
	}
	if resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonUnavailable {
		t.Fatalf("shed = %+v, want allow + ReasonUnavailable", resp)
	}
	if got := h.server.Stats().Overloaded; got != 1 {
		t.Errorf("overloaded = %d, want 1", got)
	}

	// The held two finish and their responses arrive; the budget is free
	// again, so a fourth request is decided, not shed.
	close(release)
	for i := 0; i < 2; i++ {
		if _, err := verdict.DecodeResponse(h.conn); err != nil {
			t.Fatal(err)
		}
	}
	if err := verdict.EncodeRequest(h.conn, big(4)); err != nil {
		t.Fatal(err)
	}
	_ = h.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err = verdict.DecodeResponse(h.conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != verdict.DecisionDeny {
		t.Fatalf("fourth = %+v, want the decider's block, not a shed", resp)
	}
	if got := h.server.Stats().Overloaded; got != 1 {
		t.Errorf("overloaded = %d, want 1, no new shed", got)
	}
}

// TestContentBudgetNeverShedsZeroContentRequests. A request that names no
// content charges nothing, so a full budget still decides it: shedding a
// content-free operation would withhold protection for no memory saved.
func TestContentBudgetNeverShedsZeroContentRequests(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	dec := &holdingDecider{entered: entered, release: release}

	srv := verdict.New(verdict.Options{
		Decider:          dec,
		InspectBytes:     1 << 20,
		MaxInflightBytes: 1 << 20,
		Budget:           10 * time.Second,
		Log:              slog.New(slog.DiscardHandler),
	})

	// Park one held full-size inspection in a goroutine: it fills the whole
	// budget and stays there (its charge is released only when the decision
	// finishes, and the decider holds it until release).
	full := usbCopy(1)
	full.Size = 1 << 20
	fullDone := make(chan struct{})
	go func() {
		defer close(fullDone)
		_ = srv.Decide(context.Background(), full)
	}()
	<-entered // the decider is holding it now; the budget is full.

	// A zero-content request is free, so it is decided even with a full
	// budget. The decider answers it at once and it is a deny.
	zero := usbCopy(2)
	zero.Size = 0
	if resp := srv.Decide(context.Background(), zero); resp.Decision != verdict.DecisionDeny {
		t.Fatalf("zero = %+v, want it decided, not shed", resp)
	}
	if got := srv.Stats().Overloaded; got != 0 {
		t.Errorf("overloaded = %d, want 0 (nothing shed)", got)
	}

	// Let the held inspection finish; it frees the charge it held.
	close(release)
	<-fullDone
}

// TestMonitorModeNeverDenies. The verdict is computed and recorded either way;
// what changes is whether anything applies it (ADR-0002).
func TestMonitorModeNeverDenies(t *testing.T) {
	monitor := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		return verdict.Result{Verdict: policy.Block, Applied: false}, nil
	})
	h := start(t, monitor, verdict.Budget)

	resp := h.ask(t, usbCopy(6))
	if resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow in monitor mode", resp.Decision)
	}
	if got := h.server.Stats().Denied; got != 0 {
		t.Errorf("denied = %d, want 0", got)
	}
}

// TestKillSwitchIsReportedDistinctly. "We chose not to enforce" and "we could
// not decide" are different facts to find in an incident timeline.
func TestKillSwitchIsReportedDistinctly(t *testing.T) {
	suppressed := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		return verdict.Result{Verdict: policy.Block, Applied: false, Suppressed: true}, nil
	})
	h := start(t, suppressed, verdict.Budget)

	resp := h.ask(t, usbCopy(7))
	if resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow while the kill switch is thrown", resp.Decision)
	}
	if resp.Reason != verdict.ReasonSuppressed {
		t.Errorf("reason = %d, want ReasonSuppressed, not a generic unavailable", resp.Reason)
	}
}

// TestOnlyStoppingVerdictsDeny. The shim is told about two outcomes, and which
// verdicts map to which is policy.Verdict.Blocks rather than a predicate here.
//
// Warn and justify permit: both hand the user experience to the service, which
// shows a message or asks for a reason. Quarantine denies, and this test said
// the opposite until 2026-09-12 -- on the reasoning that quarantine "permits the
// copy and acts on the file afterwards".
//
// That reading lost an argument with the rest of the system. simulate.isBlocking
// counts quarantine as blocking, risk.Score scores it as "operation was
// blocked", and ingest rates it high severity -- so an admin ran the simulator
// against a quarantine policy, was told how many operations it would stop,
// switched it on, and it stopped none of them. It is also incoherent on the
// channel that matters most: there is no afterwards for a file already written
// to a USB stick somebody is about to unplug, or for an upload already posted.
func TestOnlyStoppingVerdictsDeny(t *testing.T) {
	for _, v := range []policy.Verdict{
		policy.Allow, policy.Log, policy.Warn, policy.Justify,
	} {
		d := deciderFunc(func(collector.Observation) (verdict.Result, error) {
			return verdict.Result{Verdict: v, Applied: true}, nil
		})
		h := start(t, d, verdict.Budget)

		if resp := h.ask(t, usbCopy(8)); resp.Decision != verdict.DecisionAllow {
			t.Errorf("verdict %q produced a kernel deny; it permits and hands the "+
				"user experience to the service", v)
		}
	}

	for _, v := range []policy.Verdict{policy.Block, policy.Quarantine} {
		d := deciderFunc(func(collector.Observation) (verdict.Result, error) {
			return verdict.Result{Verdict: v, Applied: true}, nil
		})
		h := start(t, d, verdict.Budget)

		if resp := h.ask(t, usbCopy(9)); resp.Decision != verdict.DecisionDeny {
			t.Errorf("verdict %q did not deny; the console, the simulator and the risk "+
				"model all report it as stopping the operation", v)
		}
	}
}

// Quarantine blocks. It is the one verdict the docs and the policy editor
// must keep describing the same way as the endpoint: it denies the
// operation and records it, and keeps no copy of the file -- it is not a
// vault that the file is moved into. If this ever stops holding, a
// "quarantine to a vault" promise drifting back into the copy is not far
// behind.
func TestQuarantineDeniesAndKeepsNoCopy(t *testing.T) {
	if !policy.Quarantine.Blocks() {
		t.Fatal("Quarantine no longer blocks; the endpoint would no longer deny it")
	}
	d := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		return verdict.Result{Verdict: policy.Quarantine, Applied: true}, nil
	})
	h := start(t, d, verdict.Budget)
	if resp := h.ask(t, usbCopy(11)); resp.Decision != verdict.DecisionDeny {
		t.Errorf("a quarantine verdict produced %v; it must deny, keeping no copy of the file", resp.Decision)
	}
}

// --- Framing ---------------------------------------------------------------

func TestRequestRoundTrips(t *testing.T) {
	want := usbCopy(42)
	var buf bytes.Buffer
	if err := verdict.EncodeRequest(&buf, want); err != nil {
		t.Fatal(err)
	}

	got, err := verdict.DecodeRequest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("round trip changed the request:\n got %+v\nwant %+v", got, want)
	}
}

// TestUnknownFramesAreRejected, and rejected is the operative word: a frame we
// cannot parse can never become a deny.
func TestUnknownFramesAreRejected(t *testing.T) {
	valid := func() []byte {
		var buf bytes.Buffer
		if err := verdict.EncodeRequest(&buf, usbCopy(1)); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	t.Run("wrong magic", func(t *testing.T) {
		frame := valid()
		binary.LittleEndian.PutUint32(frame[0:4], 0xDEADBEEF)
		if _, err := verdict.DecodeRequest(bytes.NewReader(frame)); !errors.Is(err, verdict.ErrBadMagic) {
			t.Errorf("err = %v, want ErrBadMagic", err)
		}
	})

	t.Run("future version", func(t *testing.T) {
		frame := valid()
		binary.LittleEndian.PutUint16(frame[4:6], verdict.Version+1)
		if _, err := verdict.DecodeRequest(bytes.NewReader(frame)); !errors.Is(err, verdict.ErrBadVersion) {
			t.Errorf("err = %v, want ErrBadVersion — a newer driver must fail open, not misparse", err)
		}
	})

	t.Run("truncated", func(t *testing.T) {
		frame := valid()
		if _, err := verdict.DecodeRequest(bytes.NewReader(frame[:len(frame)-5])); err == nil {
			t.Error("a truncated frame decoded without error")
		}
	})
}

// TestOversizedStringIsRefusedWithoutAllocating. A frame claiming a four-gigabyte
// path must cost us nothing: an agent that can be made to allocate arbitrarily by
// anything that can write to the pipe is a denial of service on the endpoint.
func TestOversizedStringIsRefusedWithoutAllocating(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(binary.LittleEndian.AppendUint32(nil, verdict.Magic))
	buf.Write(binary.LittleEndian.AppendUint16(nil, verdict.Version))
	buf.Write(make([]byte, 2))                                   // reserved
	buf.Write(binary.LittleEndian.AppendUint64(nil, 1))          // id
	buf.Write(binary.LittleEndian.AppendUint32(nil, 0))          // pid
	buf.Write(make([]byte, 4))                                   // reserved
	buf.Write(binary.LittleEndian.AppendUint64(nil, 0))          // size
	buf.Write(binary.LittleEndian.AppendUint16(nil, 1))          // one string
	buf.Write(make([]byte, 2))                                   // reserved
	buf.Write(binary.LittleEndian.AppendUint32(nil, 0xFFFFFFF0)) // claimed length
	// No payload follows, deliberately: if the decoder allocated first it would
	// block here or exhaust memory instead of returning.

	if _, err := verdict.DecodeRequest(bytes.NewReader(buf.Bytes())); !errors.Is(err, verdict.ErrFrameTooBig) {
		t.Errorf("err = %v, want ErrFrameTooBig", err)
	}
}

// TestOlderDriverWithFewerFields. The driver and the service update on
// different days -- a customer reboots between them -- so a short field list is
// a normal state, not an error.
func TestOlderDriverWithFewerFields(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(binary.LittleEndian.AppendUint32(nil, verdict.Magic))
	buf.Write(binary.LittleEndian.AppendUint16(nil, verdict.Version))
	buf.Write(make([]byte, 2))
	buf.Write(binary.LittleEndian.AppendUint64(nil, 77))
	buf.Write(binary.LittleEndian.AppendUint32(nil, 900))
	buf.Write(make([]byte, 4))
	buf.Write(binary.LittleEndian.AppendUint64(nil, 128))
	buf.Write(binary.LittleEndian.AppendUint16(nil, 3)) // sid, channel, operation only
	buf.Write(make([]byte, 2))
	for _, v := range []string{"S-1-5-21-9", collector.ChannelFile, collector.OpCopy} {
		buf.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(v))))
		buf.WriteString(v)
	}

	got, err := verdict.DecodeRequest(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("an older driver's frame was rejected: %v", err)
	}
	if got.Channel != collector.ChannelFile || got.Operation != collector.OpCopy {
		t.Errorf("fields that were sent did not survive: %+v", got)
	}
	if got.Path != "" || got.DestKind != "" {
		t.Errorf("fields that were not sent came back non-empty: %+v", got)
	}
}

// TestMalformedFrameDropsTheConnection rather than guessing at the stream.
// Once we have lost our place in it, the only safe move is to make the shim
// reconnect -- and until it does, it permits everything.
func TestMalformedFrameDropsTheConnection(t *testing.T) {
	h := start(t, blockAll(), verdict.Budget)

	if _, err := h.conn.Write([]byte("this is not a frame, not even close!!")); err != nil {
		t.Fatal(err)
	}

	_ = h.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := verdict.DecodeResponse(h.conn); err == nil {
		t.Error("the server answered a frame it could not parse")
	} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		// A reset is fine too; what matters is that the connection went away.
		t.Logf("connection ended with %v", err)
	}

	if got := h.server.Stats().Malformed; got != 1 {
		t.Errorf("malformed = %d, want 1", got)
	}
}

// --- Concurrency -----------------------------------------------------------

// countingWriter records how many Writes a response takes.
type countingWriter struct {
	writes int
	bytes  int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.writes++
	c.bytes += len(p)
	return len(p), nil
}

// TestResponseIsASingleWrite is what keeps concurrent decisions from
// interleaving half-frames on a shared connection.
//
// The server deliberately holds no write lock. net.Conn documents that
// concurrent method calls are safe, and every implementation serialises an
// individual write internally -- so one Write per response is the whole of the
// guarantee. Split a response across two Writes and two goroutines can land
// between them, which desynchronises the shim permanently; on a machine
// enforcing file I/O that is not recoverable without a reboot.
func TestResponseIsASingleWrite(t *testing.T) {
	var w countingWriter
	if err := verdict.EncodeResponse(&w, verdict.Response{ID: 1, Decision: verdict.DecisionDeny}); err != nil {
		t.Fatal(err)
	}
	if w.writes != 1 {
		t.Errorf("EncodeResponse made %d writes, want exactly 1 -- concurrent responses "+
			"share a connection with no lock, so a split frame interleaves", w.writes)
	}
	if w.bytes != 16 {
		t.Errorf("response is %d bytes, want the fixed 16", w.bytes)
	}
}

// TestEveryRequestGetsExactlyOneAnswer, including when decisions finish out of
// the order they arrived.
func TestEveryRequestGetsExactlyOneAnswer(t *testing.T) {
	staggered := deciderFunc(func(obs collector.Observation) (verdict.Result, error) {
		// Vary the work so answers genuinely come back out of order.
		time.Sleep(time.Duration(len(obs.Object.Path)%7) * time.Millisecond)
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	})
	h := start(t, staggered, verdict.Budget)

	const n = 200
	for i := 0; i < n; i++ {
		req := usbCopy(uint64(i))
		req.Path = `C:\` + string(bytes.Repeat([]byte("a"), i%13)) + ".csv"
		if err := verdict.EncodeRequest(h.conn, req); err != nil {
			t.Fatal(err)
		}
	}

	seen := map[uint64]bool{}
	_ = h.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	for i := 0; i < n; i++ {
		resp, err := verdict.DecodeResponse(h.conn)
		if err != nil {
			t.Fatalf("response %d: %v — the stream is desynchronised", i, err)
		}
		if resp.ID >= n {
			t.Fatalf("response carried id %d, which we never sent", resp.ID)
		}
		if seen[resp.ID] {
			t.Fatalf("id %d answered twice", resp.ID)
		}
		seen[resp.ID] = true
	}
	if len(seen) != n {
		t.Errorf("got %d distinct answers, want %d", len(seen), n)
	}
}

// TestShimAttachedReportsReality. Monitor-mode agents have no driver at all, and
// claiming a healthy shim when there is none makes the fleet health signal
// worthless -- it is a promotion gate.
func TestShimAttachedReportsReality(t *testing.T) {
	srv := verdict.New(verdict.Options{Decider: blockAll(), Log: slog.New(slog.DiscardHandler)})
	if srv.ShimAttached() {
		t.Error("a server nothing has connected to reports an attached shim")
	}

	h := start(t, blockAll(), verdict.Budget)
	h.ask(t, usbCopy(1))
	if !h.server.ShimAttached() {
		t.Error("a server with a live connection reports no shim")
	}
}

// --- Fail-closed (ADR-0004 control 2) --------------------------------------

// decideWith builds a server with a fail-closed hook and calls Decide directly.
func decideWith(d verdict.Decider, budget time.Duration, hook func(verdict.Request) bool) (*verdict.Server, func(ctx context.Context) verdict.Response) {
	srv := verdict.New(verdict.Options{
		Decider: d, Budget: budget, FailClosed: hook,
		Log: slog.New(slog.DiscardHandler),
	})
	return srv, func(ctx context.Context) verdict.Response { return srv.Decide(ctx, usbCopy(1)) }
}

func stalled(t *testing.T) deciderFunc {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(collector.Observation) (verdict.Result, error) {
		<-release
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	}
}

func TestFailClosedDeniesOnBudgetExpiry(t *testing.T) {
	srv, decide := decideWith(stalled(t), 30*time.Millisecond, func(verdict.Request) bool { return true })

	resp := decide(context.Background())
	if resp.Decision != verdict.DecisionDeny || resp.Reason != verdict.ReasonFailClosed {
		t.Errorf("decision = %d reason = %d, want deny/ReasonFailClosed", resp.Decision, resp.Reason)
	}
	st := srv.Stats()
	if st.FailClosedDenied != 1 || st.Timeouts != 1 || st.Denied != 1 {
		t.Errorf("stats = %+v, want FailClosedDenied=1 Timeouts=1 Denied=1", st)
	}
}

func TestFailClosedHookFalseOrNilStillAllows(t *testing.T) {
	for name, hook := range map[string]func(verdict.Request) bool{
		"nil":   nil,
		"false": func(verdict.Request) bool { return false },
	} {
		_, decide := decideWith(stalled(t), 30*time.Millisecond, hook)
		resp := decide(context.Background())
		if resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonTimeout {
			t.Errorf("%s hook: decision = %d reason = %d, want allow/timeout", name, resp.Decision, resp.Reason)
		}
	}
}

func TestFailClosedHookPanicAllows(t *testing.T) {
	_, decide := decideWith(stalled(t), 30*time.Millisecond, func(verdict.Request) bool { panic("hook") })
	if resp := decide(context.Background()); resp.Decision != verdict.DecisionAllow {
		t.Errorf("decision = %d, want allow when the hook panics", resp.Decision)
	}
}

// Fail-closed is for budget expiry only; every other failure stays allow.
func TestFailClosedDoesNotApplyToOtherFailures(t *testing.T) {
	hook := func(verdict.Request) bool { return true }

	t.Run("decider error", func(t *testing.T) {
		_, decide := decideWith(deciderFunc(func(collector.Observation) (verdict.Result, error) {
			return verdict.Result{}, errors.New("broken")
		}), verdict.Budget, hook)
		if resp := decide(context.Background()); resp.Decision != verdict.DecisionAllow {
			t.Errorf("decision = %d, want allow", resp.Decision)
		}
	})

	t.Run("panic", func(t *testing.T) {
		_, decide := decideWith(deciderFunc(func(collector.Observation) (verdict.Result, error) {
			panic("boom")
		}), verdict.Budget, hook)
		if resp := decide(context.Background()); resp.Decision != verdict.DecisionAllow {
			t.Errorf("decision = %d, want allow", resp.Decision)
		}
	})

	t.Run("suppressed", func(t *testing.T) {
		_, decide := decideWith(deciderFunc(func(collector.Observation) (verdict.Result, error) {
			return verdict.Result{Verdict: policy.Block, Suppressed: true}, nil
		}), verdict.Budget, hook)
		resp := decide(context.Background())
		if resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonSuppressed {
			t.Errorf("decision = %d reason = %d, want allow/suppressed", resp.Decision, resp.Reason)
		}
	})

	t.Run("parent cancellation", func(t *testing.T) {
		_, decide := decideWith(stalled(t), 10*time.Second, hook)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if resp := decide(ctx); resp.Decision != verdict.DecisionAllow {
			t.Errorf("decision = %d, want allow when the parent is cancelled", resp.Decision)
		}
	})
}

// Overload over the socket path stays allow even with a hook that says deny.
func TestFailClosedDoesNotApplyToOverload(t *testing.T) {
	release := make(chan struct{})
	var inFlight sync.WaitGroup
	blocked := deciderFunc(func(collector.Observation) (verdict.Result, error) {
		inFlight.Done()
		<-release
		return verdict.Result{Verdict: policy.Block, Applied: true}, nil
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := verdict.New(verdict.Options{
		Decider: blocked, Budget: 10 * time.Second, Log: slog.New(slog.DiscardHandler),
		FailClosed: func(verdict.Request) bool { return true },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { close(release); conn.Close(); cancel(); <-done })

	inFlight.Add(verdict.MaxInFlight)
	for i := 0; i < verdict.MaxInFlight; i++ {
		if err := verdict.EncodeRequest(conn, usbCopy(uint64(100+i))); err != nil {
			t.Fatal(err)
		}
	}
	inFlight.Wait()

	if err := verdict.EncodeRequest(conn, usbCopy(999)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := verdict.DecodeResponse(conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != verdict.DecisionAllow || resp.Reason != verdict.ReasonUnavailable {
		t.Errorf("decision = %d reason = %d, want allow/unavailable on overload", resp.Decision, resp.Reason)
	}
}

func TestRegisterShimFlipsShimAttached(t *testing.T) {
	srv := verdict.New(verdict.Options{Decider: blockAll(), Log: slog.New(slog.DiscardHandler)})
	if srv.ShimAttached() {
		t.Fatal("attached before RegisterShim")
	}
	release := srv.RegisterShim()
	if !srv.ShimAttached() {
		t.Error("not attached after RegisterShim")
	}
	release()
	if srv.ShimAttached() {
		t.Error("still attached after release")
	}
	release() // idempotent: must not drive the count negative
	other := srv.RegisterShim()
	if !srv.ShimAttached() {
		t.Error("a second registration after a double release is not attached")
	}
	other()
	if srv.ShimAttached() {
		t.Error("still attached after the second release")
	}
}

// TestBudgetSitsInsideTheShimDeadline. The gap is the whole design: it is what
// makes the fail-open ours, recorded and counted, instead of the driver's and
// invisible.
func TestBudgetSitsInsideTheShimDeadline(t *testing.T) {
	if verdict.Budget >= verdict.ShimDeadline {
		t.Fatalf("Budget %s is not inside ShimDeadline %s", verdict.Budget, verdict.ShimDeadline)
	}
	if margin := verdict.ShimDeadline - verdict.Budget; margin < time.Second {
		t.Errorf("only %s of margin between our budget and the shim's deadline; "+
			"IPC and scheduling need more room than that", margin)
	}
}
