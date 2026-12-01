package verdict

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// fakePort stands in for fltlib.dll. Messages pushed on msgs are delivered to
// GetMessage exactly as FilterGetMessage would write them; replies land on
// replies.
type fakePort struct {
	msgs      chan []byte
	replies   chan []byte
	cancelled chan struct{}
	once      sync.Once
	closed    atomic.Int32
	inGet     atomic.Int32
	send      func(in, out []byte) (int, error)
	// reportZero makes GetMessage report 0 bytes, as a platform that does not
	// return the count would.
	reportZero bool
}

func newFakePort() *fakePort {
	return &fakePort{
		msgs:      make(chan []byte, 256),
		replies:   make(chan []byte, 256),
		cancelled: make(chan struct{}),
	}
}

func (p *fakePort) GetMessage(buf []byte) (int, error) {
	p.inGet.Add(1)
	defer p.inGet.Add(-1)
	select {
	case m, ok := <-p.msgs:
		if !ok {
			return 0, errors.New("port disconnected")
		}
		// FilterGetMessage leaves the rest of the buffer as it was; simulate
		// stale bytes from an earlier, longer message.
		for i := range buf {
			buf[i] = 0xAA
		}
		n := copy(buf, m)
		if p.reportZero {
			return 0, nil
		}
		return n, nil
	case <-p.cancelled:
		return 0, ErrPortCancelled
	}
}

func (p *fakePort) Reply(b []byte) error {
	if p.closed.Load() != 0 {
		return errors.New("reply after close")
	}
	p.replies <- append([]byte(nil), b...)
	return nil
}

func (p *fakePort) Send(in, out []byte) (int, error) {
	if p.send == nil {
		return 0, errors.New("no control channel")
	}
	return p.send(in, out)
}

func (p *fakePort) Cancel() { p.once.Do(func() { close(p.cancelled) }) }

func (p *fakePort) Close() error {
	p.Cancel()
	p.closed.Add(1)
	return nil
}

// message builds what FilterGetMessage writes: FILTER_MESSAGE_HEADER, then
// the driver's buffer.
func message(t *testing.T, msgID uint64, replyLen uint32, req Request) []byte {
	t.Helper()
	var frame bytes.Buffer
	if err := EncodeRequest(&frame, req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, filterMessageHeaderBytes)
	binary.LittleEndian.PutUint32(head[0:4], replyLen)
	binary.LittleEndian.PutUint64(head[8:16], msgID)
	return append(head, frame.Bytes()...)
}

// reply decodes what FilterReplyMessage was handed.
func reply(t *testing.T, b []byte) (msgID uint64, status uint32, resp Response) {
	t.Helper()
	if len(b) != filterReplyHeaderBytes+responseBytes {
		t.Fatalf("reply is %d bytes, want %d", len(b), filterReplyHeaderBytes+responseBytes)
	}
	resp, err := DecodeResponse(bytes.NewReader(b[filterReplyHeaderBytes:]))
	if err != nil {
		t.Fatal(err)
	}
	return binary.LittleEndian.Uint64(b[8:16]), binary.LittleEndian.Uint32(b[0:4]), resp
}

func waitReply(t *testing.T, p *fakePort) []byte {
	t.Helper()
	select {
	case b := <-p.replies:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no reply from the server")
		return nil
	}
}

type decideFunc func(collector.Observation) (Result, error)

func (f decideFunc) Evaluate(_ context.Context, o collector.Observation) (Result, error) { return f(o) }

func blockEverything() decideFunc {
	return func(collector.Observation) (Result, error) {
		return Result{Verdict: policy.Block, Applied: true}, nil
	}
}

func testServer(d Decider, opt ...func(*Options)) *Server {
	o := Options{Decider: d, Log: slog.New(slog.DiscardHandler), Budget: 200 * time.Millisecond}
	for _, f := range opt {
		f(&o)
	}
	return New(o)
}

// serve runs ServeFilterPort and returns a function that stops it and reports
// what it returned.
func serve(t *testing.T, s *Server, p FilterPort) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeFilterPort(ctx, p, 2) }()
	var once sync.Once
	var err error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("ServeFilterPort did not return after cancellation")
			}
		})
		return err
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func usbWrite(id uint64) Request {
	return Request{
		ID: id, PID: 4242, SID: "S-1-5-21-1-2-3-1001",
		Channel: collector.ChannelUSB, Operation: collector.OpWrite,
		Process:  `\Device\HarddiskVolume3\Windows\explorer.exe`,
		Path:     `\Device\HarddiskVolume9\payroll.xlsx`,
		DestKind: "removable", DestVolume: `\Device\HarddiskVolume9`, DestSerial: "0401abcd",
	}
}

func TestParseFilterMessage(t *testing.T) {
	buf := make([]byte, 64)
	binary.LittleEndian.PutUint32(buf[0:4], 16)
	binary.LittleEndian.PutUint64(buf[8:16], 0xfeedface)

	id, rl, frame, err := parseFilterMessage(buf, 40)
	if err != nil || id != 0xfeedface || rl != 16 || len(frame) != 24 {
		t.Fatalf("got id=%#x replyLen=%d frame=%d err=%v", id, rl, len(frame), err)
	}
	// An unknown count means "the whole buffer": the frame is self-delimiting.
	if _, _, frame, _ = parseFilterMessage(buf, 0); len(frame) != 48 {
		t.Errorf("n=0: frame is %d bytes, want 48", len(frame))
	}
	if _, _, frame, _ = parseFilterMessage(buf, 1<<20); len(frame) != 48 {
		t.Errorf("n past the buffer: frame is %d bytes, want 48", len(frame))
	}
	if _, _, _, err = parseFilterMessage(buf[:10], 10); !errors.Is(err, errShortMessage) {
		t.Errorf("short message: err = %v", err)
	}
}

func TestFilterReplyLayout(t *testing.T) {
	b := encodeFilterReply(0x0102030405060708, Response{ID: 77, Decision: DecisionDeny, Reason: ReasonPolicyDeny})
	id, status, resp := reply(t, b)
	if id != 0x0102030405060708 || status != 0 {
		t.Errorf("header: id=%#x status=%#x", id, status)
	}
	if !bytes.Equal(b[4:8], []byte{0, 0, 0, 0}) {
		t.Errorf("padding is not zero: % x", b[4:8])
	}
	if resp.ID != 77 || resp.Decision != DecisionDeny || resp.Reason != ReasonPolicyDeny {
		t.Errorf("body: %+v", resp)
	}
}

func TestDriverStatsDecode(t *testing.T) {
	b := make([]byte, driverStatsBytes)
	binary.LittleEndian.PutUint32(b[0:4], controlMagic)
	binary.LittleEndian.PutUint16(b[4:6], controlVersion)
	for i := 0; i < 6; i++ {
		binary.LittleEndian.PutUint64(b[8+8*i:], uint64(10+i))
	}
	st, err := decodeDriverStats(b)
	if err != nil {
		t.Fatal(err)
	}
	want := DriverStats{Asked: 10, Denied: 11, Timeouts: 12, Errors: 13, NoClient: 14, Skipped: 15}
	if st != want {
		t.Errorf("got %+v, want %+v", st, want)
	}

	if _, err := decodeDriverStats(b[:20]); !errors.Is(err, ErrMalformed) {
		t.Errorf("short: %v", err)
	}
	bad := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(bad[0:4], Magic)
	if _, err := decodeDriverStats(bad); !errors.Is(err, ErrBadMagic) {
		t.Errorf("wrong magic: %v", err)
	}
	bad = append([]byte(nil), b...)
	binary.LittleEndian.PutUint16(bad[4:6], 9)
	if _, err := decodeDriverStats(bad); !errors.Is(err, ErrBadVersion) {
		t.Errorf("wrong version: %v", err)
	}

	q := encodeStatsQuery()
	if len(q) != controlRequestBytes || binary.LittleEndian.Uint32(q) != controlMagic ||
		binary.LittleEndian.Uint16(q[6:]) != controlCmdStats {
		t.Errorf("stats query = % x", q)
	}

	p := newFakePort()
	p.send = func(in, out []byte) (int, error) {
		if !bytes.Equal(in, q) {
			t.Errorf("sent % x", in)
		}
		return copy(out, b), nil
	}
	if got, err := QueryDriverStats(p); err != nil || got != want {
		t.Errorf("QueryDriverStats = %+v, %v", got, err)
	}
}

func TestFilterPortAppliesADeny(t *testing.T) {
	var seen atomic.Value
	s := testServer(decideFunc(func(o collector.Observation) (Result, error) {
		seen.Store(o)
		return Result{Verdict: policy.Block, Applied: true}, nil
	}))
	p := newFakePort()
	serve(t, s, p)

	p.msgs <- message(t, 900, responseBytes, usbWrite(31))
	id, _, resp := reply(t, waitReply(t, p))
	if id != 900 {
		t.Errorf("reply carries message id %d, want 900", id)
	}
	if resp.ID != 31 || resp.Decision != DecisionDeny || resp.Reason != ReasonPolicyDeny {
		t.Errorf("response = %+v", resp)
	}
	o := seen.Load().(collector.Observation)
	if o.Channel != collector.ChannelUSB || o.Destination.Serial != "0401abcd" || o.Actor.SID != "S-1-5-21-1-2-3-1001" {
		t.Errorf("observation = %+v", o)
	}
	if st := s.Stats(); st.Requests != 1 || st.Denied != 1 {
		t.Errorf("stats = %+v", st)
	}
}

// A platform that does not report the byte count, and a buffer full of stale
// bytes after the frame, must still decode: the frame is self-delimiting.
func TestFilterPortToleratesAnUnknownLength(t *testing.T) {
	s := testServer(blockEverything())
	p := newFakePort()
	p.reportZero = true
	serve(t, s, p)

	p.msgs <- message(t, 5, responseBytes, usbWrite(6))
	if _, _, resp := reply(t, waitReply(t, p)); resp.Decision != DecisionDeny || resp.ID != 6 {
		t.Errorf("response = %+v", resp)
	}
}

func TestFilterPortAllowsAMalformedFrameAtOnce(t *testing.T) {
	s := testServer(blockEverything())
	p := newFakePort()
	serve(t, s, p)

	msg := message(t, 41, responseBytes, usbWrite(1))
	binary.LittleEndian.PutUint32(msg[filterMessageHeaderBytes:], 0xdeadbeef) // break the magic
	p.msgs <- msg

	id, _, resp := reply(t, waitReply(t, p))
	if id != 41 || resp.Decision != DecisionAllow || resp.Reason != ReasonUnavailable {
		t.Errorf("malformed frame answered id=%d %+v, want an immediate allow", id, resp)
	}
	if st := s.Stats(); st.Malformed != 1 || st.Requests != 0 {
		t.Errorf("stats = %+v", st)
	}

	// And the reader is still serving.
	p.msgs <- message(t, 42, responseBytes, usbWrite(2))
	if _, _, resp := reply(t, waitReply(t, p)); resp.Decision != DecisionDeny {
		t.Errorf("after a malformed frame: %+v", resp)
	}
}

func TestFilterPortDoesNotOverflowTheDriversReplyBuffer(t *testing.T) {
	s := testServer(blockEverything())
	p := newFakePort()
	serve(t, s, p)

	p.msgs <- message(t, 1, responseBytes-1, usbWrite(1))
	p.msgs <- message(t, 2, responseBytes, usbWrite(2))
	id, _, _ := reply(t, waitReply(t, p))
	if id != 2 {
		t.Errorf("first reply is for message %d; a driver with a short reply buffer must get none", id)
	}
	// Two readers: the first message may still be in the other one's hands.
	waitUntil(t, "the short reply buffer to be counted", func() bool { return s.Stats().Malformed == 1 })
	select {
	case b := <-p.replies:
		id, _, _ := reply(t, b)
		t.Errorf("message %d was answered; a driver with a short reply buffer must get none", id)
	default:
	}
}

func TestFilterPortTimesOutToAllow(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	s := testServer(decideFunc(func(collector.Observation) (Result, error) {
		<-release
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), func(o *Options) { o.Budget = 20 * time.Millisecond })
	p := newFakePort()
	serve(t, s, p)

	p.msgs <- message(t, 3, responseBytes, usbWrite(3))
	if _, _, resp := reply(t, waitReply(t, p)); resp.Decision != DecisionAllow || resp.Reason != ReasonTimeout {
		t.Errorf("response = %+v, want allow/timeout", resp)
	}
	if s.Stats().Timeouts != 1 {
		t.Errorf("timeouts = %d", s.Stats().Timeouts)
	}
}

func TestFilterPortAllowsWhenOverloaded(t *testing.T) {
	release := make(chan struct{})
	s := testServer(decideFunc(func(collector.Observation) (Result, error) {
		<-release
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), func(o *Options) { o.Budget = 5 * time.Second })
	p := newFakePort()
	stop := serve(t, s, p)

	for i := 0; i < MaxInFlight; i++ {
		p.msgs <- message(t, uint64(i), responseBytes, usbWrite(uint64(i)))
	}
	// Wait until every slot is taken.
	deadline := time.Now().Add(5 * time.Second)
	for len(s.sem) < MaxInFlight && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	p.msgs <- message(t, 999, responseBytes, usbWrite(999))
	id, _, resp := reply(t, waitReply(t, p))
	if id != 999 || resp.Decision != DecisionAllow || resp.Reason != ReasonUnavailable {
		t.Errorf("overloaded: id=%d %+v", id, resp)
	}
	close(release)
	for i := 0; i < MaxInFlight; i++ {
		waitReply(t, p)
	}
	_ = stop()
	if s.Stats().Overloaded != 1 {
		t.Errorf("overloaded = %d", s.Stats().Overloaded)
	}
}

// Shutdown waits for every decision in flight, so the caller can close the
// port without a reply racing the close.
func TestFilterPortShutdownDrainsInFlightDecisions(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	s := testServer(decideFunc(func(collector.Observation) (Result, error) {
		close(entered)
		<-release
		return Result{Verdict: policy.Allow, Applied: true}, nil
	}), func(o *Options) { o.Budget = 5 * time.Second })
	p := newFakePort()
	stop := serve(t, s, p)

	p.msgs <- message(t, 1, responseBytes, usbWrite(1))
	<-entered

	done := make(chan error, 1)
	go func() { done <- stop() }()
	// The cancellation reaches the decision as a timeout-allow. Either way a
	// reply is written before ServeFilterPort returns.
	go func() { time.Sleep(20 * time.Millisecond); close(release) }()
	if err := <-done; err != nil {
		t.Errorf("ServeFilterPort returned %v on cancellation, want nil", err)
	}
	select {
	case <-p.replies:
	default:
		t.Error("ServeFilterPort returned with a decision still unanswered")
	}
	if p.inGet.Load() != 0 {
		t.Error("ServeFilterPort returned with a GetMessage outstanding")
	}
}

func TestFilterPortReportsADisconnect(t *testing.T) {
	s := testServer(blockEverything())
	p := newFakePort()
	close(p.msgs)
	err := s.ServeFilterPort(context.Background(), p, 3)
	if err == nil || !strings.Contains(err.Error(), "disconnected") {
		t.Errorf("err = %v, want the port's error", err)
	}
}

func TestEnrichRunsBeforeTheDecision(t *testing.T) {
	var got atomic.Value
	s := testServer(decideFunc(func(o collector.Observation) (Result, error) {
		got.Store(o)
		return Result{Verdict: policy.Allow}, nil
	}), func(o *Options) {
		o.Enrich = func(r Request) Request {
			r.Path = `E:\payroll.xlsx`
			r.User = `CORP\asha`
			return r
		}
	})
	s.Decide(context.Background(), usbWrite(1))
	o := got.Load().(collector.Observation)
	if o.Object.Path != `E:\payroll.xlsx` || o.Actor.User != `CORP\asha` {
		t.Errorf("observation = %+v", o)
	}
}

func TestAPanickingEnrichAllows(t *testing.T) {
	s := testServer(blockEverything(), func(o *Options) {
		o.Enrich = func(Request) Request { panic("bad path") }
	})
	resp := s.Decide(context.Background(), usbWrite(1))
	if resp.Decision != DecisionAllow || resp.Reason != ReasonUnavailable {
		t.Errorf("response = %+v", resp)
	}
	if s.Stats().Panics != 1 {
		t.Errorf("panics = %d", s.Stats().Panics)
	}
}

func TestRunFilterPortHasNoPortOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has a filter port")
	}
	s := testServer(blockEverything())
	if err := RunFilterPort(context.Background(), s, FilterPortOptions{}); !errors.Is(err, ErrNoShim) {
		t.Errorf("err = %v, want ErrNoShim", err)
	}
	if s.ShimAttached() {
		t.Error("attached with no driver")
	}
}

// ShimAttached -- and so the heartbeat's shim_healthy -- is true exactly while
// a driver connection is live: not before the driver is reachable, and not
// after it goes away.
func TestRunFilterPortReportsAttachOnlyWhileConnected(t *testing.T) {
	s := testServer(blockEverything())

	var (
		mu    sync.Mutex
		calls int
		ports []*fakePort
	)
	connect := func() (FilterPort, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return nil, errors.New("driver not loaded")
		}
		p := newFakePort()
		ports = append(ports, p)
		return p, nil
	}
	current := func() *fakePort {
		mu.Lock()
		defer mu.Unlock()
		if len(ports) == 0 {
			return nil
		}
		return ports[len(ports)-1]
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunFilterPort(ctx, s, FilterPortOptions{
			Connect: connect, Retry: 5 * time.Millisecond, StatsEvery: -1,
			Log: slog.New(slog.DiscardHandler),
		})
	}()

	waitUntil(t, "the driver connection", func() bool { return current() != nil && s.ShimAttached() })

	// The connection works end to end.
	p := current()
	p.msgs <- message(t, 1, responseBytes, usbWrite(1))
	if _, _, resp := reply(t, waitReply(t, p)); resp.Decision != DecisionDeny {
		t.Errorf("response = %+v", resp)
	}

	// The driver unloads: the port fails, the shim is detached and closed, and
	// the loop reconnects.
	close(p.msgs)
	waitUntil(t, "the reconnect", func() bool { return current() != p && s.ShimAttached() })
	if p.closed.Load() == 0 {
		t.Error("the dead port was not closed")
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("RunFilterPort returned %v on cancellation", err)
	}
	if s.ShimAttached() {
		t.Error("still attached after the loop stopped")
	}
	if current().closed.Load() == 0 {
		t.Error("the last port was not closed")
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
