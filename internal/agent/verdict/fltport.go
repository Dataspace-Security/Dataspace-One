package verdict

// Portable half of the Windows filter communication port client. No build
// tag: the message framing, the reader loop and the reconnect loop touch no
// syscall, so they are tested on every OS against a fake port. The Windows
// half (fltlib.dll calls, overlapped I/O) is listener_windows_fltport.go.
//
// Why a filter port and not the named pipe. A minifilter cannot open a named
// pipe safely from an arbitrary I/O path: it would issue a create on another
// file system from inside its own create callback, with every lock the caller
// holds. The filter manager's communication port is the mechanism Microsoft
// built for exactly this exchange (FltSendMessage in the kernel,
// FilterGetMessage / FilterReplyMessage here), it carries its own timeout, and
// the filter manager tears it down cleanly when either side goes away. The
// direction inverts relative to the pipe: the agent is the client and the
// driver owns the port. The pipe stays (listener_windows.go) for the
// dssonectl shim simulator and the tests; nothing in the driver uses it.
//
// The body of every message is an ordinary DSVR frame (protocol.go), so the
// decision path, the counters and the fail-open rules are the ones the pipe
// and the macOS socket already use.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Names and sizes shared with the driver. Mirrored in
// deploy/shims/windows/minifilter/dssone_port.h and kept in lock-step by
// fltport_header_test.go.
const (
	// FilterPortName is the port the minifilter creates with
	// FltCreateCommunicationPort.
	FilterPortName = `\DssOneVerdictPort`
	// FilterDriverName is the minifilter's service name, as FilterLoad and
	// fltmc know it.
	FilterDriverName = "dssonefilter"

	// filterMessageHeaderBytes is sizeof(FILTER_MESSAGE_HEADER): ULONG
	// ReplyLength, four bytes of padding, ULONGLONG MessageId. Sixteen on
	// both x64 and x86, because MSVC aligns ULONGLONG to eight on both.
	filterMessageHeaderBytes = 16
	// filterReplyHeaderBytes is sizeof(FILTER_REPLY_HEADER): NTSTATUS
	// Status, padding, ULONGLONG MessageId.
	filterReplyHeaderBytes = 16

	// FilterPortReaders is how many FilterGetMessage calls the agent keeps
	// outstanding. Each one is a kernel thread's request that can be picked up
	// immediately; the decisions themselves are bounded by MaxInFlight.
	FilterPortReaders = 4

	// FilterPortRetry is how often the agent tries to load and connect to the
	// driver while it is absent.
	FilterPortRetry = 15 * time.Second
)

// Control messages: user mode to driver (FilterSendMessage). The only one is
// a counters query, so the kernel-side fail-opens -- a timeout the driver
// counted, which by definition never reached this process -- are visible.
const (
	controlMagic        uint32 = 0x44534d46 // "DSMF"
	controlVersion      uint16 = 1
	controlCmdStats     uint16 = 1
	controlRequestBytes        = 8  // magic u32, version u16, command u16
	driverStatsBytes           = 56 // magic u32, version u16, reserved u16, 6 x u64
)

var (
	// ErrPortCancelled is what a FilterPort returns from GetMessage once
	// Cancel has been called.
	ErrPortCancelled = errors.New("verdict: filter port cancelled")
	errShortMessage  = errors.New("verdict: filter message shorter than its header")
	errReplyTooSmall = errors.New("verdict: driver expects a reply smaller than a response")
)

// FilterPort is a connected filter communication port, as user mode sees it.
// The Windows implementation wraps fltlib.dll; tests use a fake.
type FilterPort interface {
	// GetMessage blocks until the driver sends a message or Cancel is called.
	// It writes FILTER_MESSAGE_HEADER followed by the driver's buffer into buf
	// and returns the number of bytes written, or 0 when the platform does not
	// report it (the DSVR frame is self-delimiting, so the caller copes).
	GetMessage(buf []byte) (int, error)
	// Reply sends FILTER_REPLY_HEADER followed by the reply body.
	Reply(buf []byte) error
	// Send is FilterSendMessage: a control message to the driver.
	Send(in, out []byte) (int, error)
	// Cancel makes every current and future GetMessage return
	// ErrPortCancelled. Safe to call more than once and concurrently.
	Cancel()
	// Close releases the port. Called only after every GetMessage and Reply
	// has returned.
	Close() error
}

// parseFilterMessage splits what FilterGetMessage wrote into the filter
// manager's message id, the reply size the driver is waiting for, and the
// driver's own buffer (one DSVR request frame).
func parseFilterMessage(buf []byte, n int) (msgID uint64, replyLen uint32, frame []byte, err error) {
	if n <= 0 || n > len(buf) {
		n = len(buf)
	}
	if n < filterMessageHeaderBytes {
		return 0, 0, nil, errShortMessage
	}
	replyLen = binary.LittleEndian.Uint32(buf[0:4])
	msgID = binary.LittleEndian.Uint64(buf[8:16])
	return msgID, replyLen, buf[filterMessageHeaderBytes:n], nil
}

// encodeFilterReply builds what FilterReplyMessage sends: a reply header with
// STATUS_SUCCESS and the message id, then one DSVR response. The driver's
// ReplyBuffer receives only the part after the header.
func encodeFilterReply(msgID uint64, resp Response) []byte {
	buf := make([]byte, filterReplyHeaderBytes, filterReplyHeaderBytes+responseBytes)
	// Status (0 = STATUS_SUCCESS) and padding are already zero.
	binary.LittleEndian.PutUint64(buf[8:16], msgID)
	var body bytes.Buffer
	_ = EncodeResponse(&body, resp) // writes to memory; cannot fail
	return append(buf, body.Bytes()...)
}

// DriverStats are the driver's own counters. Every field except Asked and
// Denied is a fail-open the agent never saw, because it happened in the
// kernel: the agent did not answer in time, the port was gone, the request
// could not be built.
type DriverStats struct {
	// Asked is requests sent to the agent.
	Asked uint64
	// Denied is BLOCK answers the driver applied.
	Denied uint64
	// Timeouts is FltSendMessage returning STATUS_TIMEOUT: the agent did not
	// answer within DSVR_SHIM_TIMEOUT_MS and the operation was allowed.
	Timeouts uint64
	// Errors is any other send failure, or a reply that did not validate.
	Errors uint64
	// NoClient is operations allowed because no agent was connected.
	NoClient uint64
	// Skipped is operations allowed without asking: wrong IRQL, a name the
	// filter manager could not produce, a frame over the size limit.
	Skipped uint64
}

func encodeStatsQuery() []byte {
	buf := make([]byte, 0, controlRequestBytes)
	buf = binary.LittleEndian.AppendUint32(buf, controlMagic)
	buf = binary.LittleEndian.AppendUint16(buf, controlVersion)
	buf = binary.LittleEndian.AppendUint16(buf, controlCmdStats)
	return buf
}

func decodeDriverStats(b []byte) (DriverStats, error) {
	if len(b) < driverStatsBytes {
		return DriverStats{}, fmt.Errorf("%w: driver stats are %d bytes, want %d", ErrMalformed, len(b), driverStatsBytes)
	}
	if got := binary.LittleEndian.Uint32(b[0:4]); got != controlMagic {
		return DriverStats{}, fmt.Errorf("%w: got %#08x", ErrBadMagic, got)
	}
	if got := binary.LittleEndian.Uint16(b[4:6]); got != controlVersion {
		return DriverStats{}, fmt.Errorf("%w: driver stats version %d", ErrBadVersion, got)
	}
	u := func(i int) uint64 { return binary.LittleEndian.Uint64(b[8+8*i : 16+8*i]) }
	return DriverStats{
		Asked: u(0), Denied: u(1), Timeouts: u(2), Errors: u(3), NoClient: u(4), Skipped: u(5),
	}, nil
}

// QueryDriverStats asks a connected driver for its counters.
func QueryDriverStats(port FilterPort) (DriverStats, error) {
	out := make([]byte, driverStatsBytes)
	n, err := port.Send(encodeStatsQuery(), out)
	if err != nil {
		return DriverStats{}, err
	}
	return decodeDriverStats(out[:n])
}

// ServeFilterPort answers the driver over a connected port until ctx ends or
// the port fails. It returns nil on ctx cancellation and the port's error
// otherwise; either way every in-flight decision has been answered (or its
// reply attempted) and no GetMessage is outstanding when it returns, so the
// caller may Close the port.
//
// The rules are the socket path's, with one improvement the message-based
// transport allows: a frame we cannot decode is still answered ALLOW, because
// the filter manager's message id is outside the frame. The kernel thread is
// released at once instead of waiting out the driver's five seconds.
func (s *Server) ServeFilterPort(ctx context.Context, port FilterPort, readers int) error {
	if readers <= 0 {
		readers = FilterPortReaders
	}
	readCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		<-readCtx.Done()
		port.Cancel()
	}()

	var (
		inflight sync.WaitGroup
		wg       sync.WaitGroup
		errs     = make(chan error, readers)
	)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Decisions get the caller's ctx, not readCtx: one reader failing
			// must not turn the other readers' in-flight decisions into
			// cancellations that count as timeouts.
			errs <- s.readPort(ctx, port, &inflight)
		}()
	}

	err := <-errs
	stop()
	wg.Wait()
	inflight.Wait()

	if ctx.Err() != nil || errors.Is(err, ErrPortCancelled) {
		return nil
	}
	return err
}

// readPort is one reader: get a message, hand it to a decision, repeat.
func (s *Server) readPort(ctx context.Context, port FilterPort, inflight *sync.WaitGroup) (err error) {
	defer func() {
		if v := recover(); v != nil {
			s.panics.Add(1)
			s.log.Error("filter port reader panicked", "panic", v)
			err = fmt.Errorf("verdict: filter port reader panicked: %v", v)
		}
	}()

	buf := make([]byte, filterMessageHeaderBytes+MaxFrameBytes)
	for {
		n, gerr := port.GetMessage(buf)
		if gerr != nil {
			return gerr
		}

		msgID, replyLen, frame, perr := parseFilterMessage(buf, n)
		if perr != nil {
			// No message id, so no way to answer. The driver's own timeout
			// releases the thread and allows.
			s.malformed.Add(1)
			s.log.Warn("short filter port message; the driver will time out and allow", "bytes", n)
			continue
		}
		if replyLen < responseBytes {
			s.malformed.Add(1)
			s.log.Warn("driver expects a reply too small for a response; it will time out and allow",
				"err", errReplyTooSmall, "reply_len", replyLen)
			continue
		}

		// DecodeRequest copies every string out of buf, so buf can be reused
		// as soon as it returns.
		req, derr := DecodeRequest(bytes.NewReader(frame))
		if derr != nil {
			s.malformed.Add(1)
			s.log.Warn("malformed request on the filter port; permitting", "err", derr)
			s.replyPort(port, msgID, Response{Decision: DecisionAllow, Reason: ReasonUnavailable})
			continue
		}

		s.requests.Add(1)

		select {
		case s.sem <- struct{}{}:
		default:
			s.overloaded.Add(1)
			s.replyPort(port, msgID, Response{ID: req.ID, Decision: DecisionAllow, Reason: ReasonUnavailable})
			continue
		}

		inflight.Add(1)
		go func(msgID uint64, req Request) {
			defer inflight.Done()
			defer func() { <-s.sem }()
			s.replyPort(port, msgID, s.decide(ctx, req))
		}(msgID, req)
	}
}

// replyPort answers one message. A failed reply is not retried: the driver
// has either already timed out (and allowed) or is gone.
func (s *Server) replyPort(port FilterPort, msgID uint64, resp Response) {
	if resp.Decision == DecisionDeny {
		s.denied.Add(1)
	}
	if err := port.Reply(encodeFilterReply(msgID, resp)); err != nil {
		s.log.Warn("could not answer the driver", "err", err, "request", resp.ID)
	}
}

// FilterPortOptions configure RunFilterPort. The zero value is production.
type FilterPortOptions struct {
	// Connect loads the driver if needed and connects to its port. Nil means
	// the platform's: fltlib.dll on Windows, ErrNoShim everywhere else.
	Connect func() (FilterPort, error)
	// Retry is the wait between connection attempts. Default FilterPortRetry.
	Retry time.Duration
	// Readers is passed to ServeFilterPort.
	Readers int
	// StatsEvery is how often the driver's counters are read and logged while
	// connected. Default ten minutes; negative disables.
	StatsEvery time.Duration
	Log        *slog.Logger
}

// RunFilterPort keeps the agent connected to the minifilter until ctx ends.
//
// It returns ErrNoShim at once on a platform without a filter port, and nil
// when ctx ends. It never returns because the driver is absent or went away:
// it retries, and ShimAttached is true only while a connection is live, so
// the heartbeat's shim_healthy says whether this endpoint can block right
// now.
func RunFilterPort(ctx context.Context, srv *Server, opt FilterPortOptions) error {
	if opt.Connect == nil {
		opt.Connect = connectFilterPort
	}
	if opt.Retry <= 0 {
		opt.Retry = FilterPortRetry
	}
	if opt.StatsEvery == 0 {
		opt.StatsEvery = 10 * time.Minute
	}
	if opt.Log == nil {
		opt.Log = srv.log
	}

	warned := false
	for {
		port, err := opt.Connect()
		switch {
		case errors.Is(err, ErrNoShim):
			return ErrNoShim
		case err != nil:
			// Logged once per outage, not once per retry: a machine whose
			// driver is not installed would otherwise write this line every
			// fifteen seconds for ever.
			if !warned {
				opt.Log.Warn("enforcement driver not reachable; file, USB and share writes are not blocked until it is",
					"err", err, "driver", FilterDriverName)
				warned = true
			}
		default:
			warned = false
			opt.Log.Info("enforcement driver connected", "port", FilterPortName)
			serr := runSession(ctx, srv, port, opt)
			if ctx.Err() != nil {
				return nil
			}
			opt.Log.Warn("enforcement driver disconnected; reconnecting", "err", serr)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(opt.Retry):
		}
	}
}

// runSession serves one connection, with the shim registered as attached for
// exactly as long as it is live.
func runSession(ctx context.Context, srv *Server, port FilterPort, opt FilterPortOptions) error {
	release := srv.RegisterShim()
	defer release()
	defer port.Close()

	sctx, stop := context.WithCancel(ctx)
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		if opt.StatsEvery > 0 {
			logDriverStats(sctx, port, opt.StatsEvery, opt.Log)
		}
	}()
	// The stats reader must be finished before the deferred Close above runs.
	defer func() { stop(); <-statsDone }()
	return srv.ServeFilterPort(sctx, port, opt.Readers)
}

// logDriverStats reports the kernel-side fail-opens. They are the failures the
// agent cannot otherwise see: a request that timed out in the driver never
// reached a decision here.
func logDriverStats(ctx context.Context, port FilterPort, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last DriverStats
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st, err := QueryDriverStats(port)
		if err != nil {
			log.Debug("could not read the driver's counters", "err", err)
			continue
		}
		if st.Timeouts != last.Timeouts || st.Errors != last.Errors {
			log.Warn("enforcement driver allowed operations without an answer",
				"timeouts", st.Timeouts, "errors", st.Errors, "asked", st.Asked,
				"denied", st.Denied, "no_client", st.NoClient, "skipped", st.Skipped)
		}
		last = st
	}
}
