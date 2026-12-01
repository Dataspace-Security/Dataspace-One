package browser_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// --- Test doubles -----------------------------------------------------------

type stubDecider struct {
	mu       sync.Mutex
	seen     []collector.Observation
	recorded []collector.Observation
	result   browser.Result
	err      error
	delay    time.Duration
}

// Evaluate mirrors the real decider: it records unless the verdict is a
// justify or an approve nobody has answered yet. The distinction is the
// whole point of both flows, so the double has to honour it or the tests
// would be about a different program.
func (d *stubDecider) Evaluate(_ context.Context, obs collector.Observation) (browser.Result, error) {
	result, err := d.run(obs)
	justifyAnswered := obs.Justification != "" || obs.Declined
	approveAnswered := obs.Approved || obs.ApprovalDenied
	pending := (result.Verdict.RequiresJustification() && !justifyAnswered) ||
		(result.Verdict.RequiresApproval() && !approveAnswered)
	if !pending {
		d.mu.Lock()
		d.recorded = append(d.recorded, obs)
		d.mu.Unlock()
	}
	return result, err
}

func (d *stubDecider) run(obs collector.Observation) (browser.Result, error) {
	d.mu.Lock()
	d.seen = append(d.seen, obs)
	delay, result, err := d.delay, d.result, d.err
	d.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	return result, err
}

// recordedObs returns the observations that were actually spooled.
func (d *stubDecider) recordedObs() []collector.Observation {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]collector.Observation, len(d.recorded))
	copy(out, d.recorded)
	return out
}

func (d *stubDecider) last() (collector.Observation, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) == 0 {
		return collector.Observation{}, false
	}
	return d.seen[len(d.seen)-1], true
}

func (d *stubDecider) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

func newServer(d *stubDecider) *browser.Server {
	return browser.New(browser.Options{
		Decider: d,
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC) },
	})
}

func blockingDecider() *stubDecider {
	return &stubDecider{result: browser.Result{Verdict: policy.Block, Applied: true}}
}

func uploadRequest(name, body, target string) browser.Request {
	return browser.Request{
		ID: 1, Kind: browser.KindUpload,
		PageURL: "https://mail.personal.example/compose", TargetURL: target,
		FileName: name, FileSize: int64(len(body)),
		Content: base64.StdEncoding.EncodeToString([]byte(body)),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}
}

// --- Framing ----------------------------------------------------------------

func TestAFrameRoundTrips(t *testing.T) {
	var buf bytes.Buffer
	want := browser.Request{ID: 7, Kind: browser.KindPaste, PageURL: "https://x.example"}
	if err := browser.WriteMessage(&buf, want); err != nil {
		t.Fatal(err)
	}

	var got browser.Request
	if err := browser.ReadMessage(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.Kind != want.Kind || got.PageURL != want.PageURL {
		t.Fatalf("round trip changed the message: %+v", got)
	}
}

// A frame claiming a huge body must be refused on the strength of the length
// alone. Allocating first and discovering the truth afterwards is how a local
// process turns a four-byte write into the agent's memory ceiling.
func TestAnOversizedFrameIsRefusedBeforeAllocating(t *testing.T) {
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], 1<<31)

	// Deliberately only the header: a reader that tried to fill the body would
	// block here forever rather than returning.
	err := browser.ReadMessage(bytes.NewReader(header[:]), &browser.Request{})
	if !errors.Is(err, browser.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestAZeroLengthFrameIsRefused(t *testing.T) {
	var header [4]byte // length 0
	if err := browser.ReadMessage(bytes.NewReader(header[:]), &browser.Request{}); err == nil {
		t.Fatal("a zero-length frame parsed; a stream that has lost sync would be read as an empty message")
	}
}

func TestAClosedStreamIsNotAnError(t *testing.T) {
	err := browser.ReadMessage(bytes.NewReader(nil), &browser.Request{})
	if !errors.Is(err, browser.ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed — the browser shutting down is ordinary", err)
	}
}

// The length prefix must describe the body exactly, or every subsequent frame
// on the stream is misparsed.
func TestTheLengthPrefixMatchesTheBody(t *testing.T) {
	var buf bytes.Buffer
	if err := browser.WriteMessage(&buf, browser.Response{ID: 3, Allow: true}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	n := binary.LittleEndian.Uint32(raw[:4])
	if int(n) != len(raw)-4 {
		t.Fatalf("prefix says %d bytes, body is %d", n, len(raw)-4)
	}
	if !json.Valid(raw[4:]) {
		t.Fatalf("body is not valid JSON: %s", raw[4:])
	}
}

// --- What reaches policy ----------------------------------------------------

// The destination is where the bytes go, not the tab the user is looking at.
// An upload widget on a corporate page that posts to a third-party bucket is
// the case that makes the difference, and getting it backwards would have a
// policy evaluate the wrong origin.
func TestTheDestinationIsTheUploadTargetNotTheTab(t *testing.T) {
	d := &stubDecider{}
	s := newServer(d)

	s.Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindUpload, FileName: "customers.csv",
		PageURL:   "https://intranet.alpha-bank.example/portal",
		TargetURL: "https://uploads.filedrop.example/v1/put",
		Content:   base64.StdEncoding.EncodeToString([]byte("hello")),
	})

	obs, ok := d.last()
	if !ok {
		t.Fatal("nothing was evaluated")
	}
	if obs.Destination.Domain != "uploads.filedrop.example" {
		t.Fatalf("destination domain = %q, want the upload target", obs.Destination.Domain)
	}
}

func TestTheTabIsUsedWhenThereIsNoSeparateTarget(t *testing.T) {
	d := &stubDecider{}
	s := newServer(d)

	s.Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindPaste,
		PageURL: "https://mail.personal.example/compose",
		Content: base64.StdEncoding.EncodeToString([]byte("a customer list")),
	})

	obs, _ := d.last()
	if obs.Destination.Domain != "mail.personal.example" {
		t.Fatalf("destination domain = %q, want the tab's host", obs.Destination.Domain)
	}
	if obs.Operation != collector.OpPasteOut {
		t.Errorf("operation = %q, want paste_out", obs.Operation)
	}
}

// A policy matching "*.example.com" must never be satisfied by a string the
// extension invented. Anything that is not an absolute http(s) URL yields no
// domain at all rather than being passed through.
func TestOnlyRealWebOriginsBecomeADomain(t *testing.T) {
	for _, target := range []string{
		"javascript:alert(1)",
		"file:///etc/passwd",
		"data:text/plain,hello",
		"not a url at all",
		"/relative/path",
		"chrome-extension://abcdef/page.html",
	} {
		d := &stubDecider{}
		newServer(d).Handle(context.Background(), browser.Request{
			ID: 1, Kind: browser.KindUpload, FileName: "x.csv",
			TargetURL: target,
			Content:   base64.StdEncoding.EncodeToString([]byte("hello")),
		})
		obs, ok := d.last()
		if !ok {
			continue
		}
		if obs.Destination.Domain != "" {
			t.Errorf("%q produced domain %q; a policy could be matched against a "+
				"string the caller made up", target, obs.Destination.Domain)
		}
	}
}

// The process name reaches ApplicationSel. A caller that could set it freely
// could satisfy an exception scoped to a trusted application.
func TestTheBrowserNameIsNotPassedThrough(t *testing.T) {
	d := &stubDecider{}
	newServer(d).Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindUpload, FileName: "x.csv",
		TargetURL: "https://x.example/u",
		Content:   base64.StdEncoding.EncodeToString([]byte("hello")),
		Browser:   "trusted-backup-agent.exe",
	})

	obs, _ := d.last()
	if obs.Actor.Process == "trusted-backup-agent.exe" {
		t.Fatal("the caller's own string reached policy as a process name; an exception " +
			"scoped to a trusted application could be satisfied by asking for it")
	}
	if obs.Actor.Process != "browser" {
		t.Errorf("process = %q, want the unknown-browser fallback", obs.Actor.Process)
	}
}

// The extension must not be able to assert who the user is. The agent fills
// that in from the logged-in session.
func TestTheExtensionCannotAssertAUser(t *testing.T) {
	d := &stubDecider{}
	newServer(d).Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindUpload, FileName: "x.csv",
		TargetURL: "https://x.example/u",
		Content:   base64.StdEncoding.EncodeToString([]byte("hello")),
	})

	obs, _ := d.last()
	if obs.Actor.User != "" {
		t.Fatalf("actor user = %q; it must be filled in by the agent, not the caller", obs.Actor.User)
	}
}

func TestContentIsCappedAtTheLimit(t *testing.T) {
	big := strings.Repeat("a", browser.MaxContentBytes+4096)
	d := &stubDecider{}
	newServer(d).Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindUpload, FileName: "big.csv",
		TargetURL: "https://x.example/u",
		Content:   base64.StdEncoding.EncodeToString([]byte(big)),
	})

	obs, ok := d.last()
	if !ok {
		t.Fatal("nothing was evaluated")
	}
	if len(obs.Inline) > browser.MaxContentBytes {
		t.Fatalf("inline content is %d bytes, want at most %d", len(obs.Inline), browser.MaxContentBytes)
	}
}

// --- Verdicts ---------------------------------------------------------------

func TestAnAppliedBlockDeniesTheUpload(t *testing.T) {
	resp := newServer(blockingDecider()).Handle(context.Background(),
		uploadRequest("customers.csv", "aadhaar data", "https://mail.personal.example/send"))

	if resp.Allow {
		t.Fatal("an applied block allowed the upload")
	}
	if resp.Reason != browser.ReasonPolicyDeny {
		t.Errorf("reason = %q, want policy_deny", resp.Reason)
	}
	if resp.Message == "" {
		t.Error("a denied upload carried no message; the user is left with a silently broken page")
	}
}

// Monitor mode is the premise of ADR-0002: the verdict is computed and recorded,
// and nothing is applied. A monitor-mode pilot that blocked would be a pilot
// nobody runs a second time.
func TestAnUnappliedBlockAllowsTheUpload(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Block, Applied: false}}
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("customers.csv", "aadhaar data", "https://mail.personal.example/send"))

	if !resp.Allow {
		t.Fatal("monitor mode blocked an upload")
	}
	if len(d.recordedObs()) != 1 {
		t.Error("monitor mode skipped the evaluation; there would be nothing to report")
	}
}

// The kill switch is a deliberate stand-down and has to be distinguishable in a
// timeline from an agent that could not decide.
func TestTheKillSwitchIsReportedAsSuppressed(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Block, Applied: false, Suppressed: true}}
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("customers.csv", "aadhaar data", "https://mail.personal.example/send"))

	if !resp.Allow {
		t.Fatal("the kill switch was thrown and the upload was still blocked")
	}
	if resp.Reason != browser.ReasonSuppressed {
		t.Fatalf("reason = %q, want suppressed — an incident timeline cannot otherwise "+
			"tell a stand-down from a failure", resp.Reason)
	}
}

// Every failure path allows. This code sits between a user and their browser.
func TestEveryFailureAllows(t *testing.T) {
	cases := []struct {
		why string
		d   *stubDecider
		req browser.Request
	}{
		{"the decider errored",
			&stubDecider{err: errors.New("policy cache unreadable")},
			uploadRequest("x.csv", "data", "https://x.example/u")},
		{"the decider hung past the budget",
			&stubDecider{delay: browser.Budget + time.Second,
				result: browser.Result{Verdict: policy.Block, Applied: true}},
			uploadRequest("x.csv", "data", "https://x.example/u")},
		{"the content was not valid base64",
			blockingDecider(),
			browser.Request{ID: 1, Kind: browser.KindUpload, FileName: "x.csv", Content: "!!!not base64!!!"}},
		{"the kind was unknown",
			blockingDecider(),
			browser.Request{ID: 1, Kind: "something-else", FileName: "x.csv"}},
		{"there was nothing to inspect",
			blockingDecider(),
			browser.Request{ID: 1, Kind: browser.KindUpload}},
	}

	for _, c := range cases {
		resp := newServer(c.d).Handle(context.Background(), c.req)
		if !resp.Allow {
			t.Errorf("%s: the upload was denied; this channel must fail open", c.why)
		}
	}
}

func TestTheResponseEchoesTheRequestID(t *testing.T) {
	req := uploadRequest("x.csv", "data", "https://x.example/u")
	req.ID = 918273
	resp := newServer(blockingDecider()).Handle(context.Background(), req)
	if resp.ID != req.ID {
		t.Fatalf("id = %d, want %d — the host matches answers to questions by id", resp.ID, req.ID)
	}
}

// A burst must not start an unbounded number of content inspections.
func TestSaturationAllowsRatherThanQueues(t *testing.T) {
	d := &stubDecider{
		delay:  2 * time.Second,
		result: browser.Result{Verdict: policy.Block, Applied: true},
	}
	s := newServer(d)

	// Fill every slot with a request that will not finish quickly.
	var wg sync.WaitGroup
	for i := 0; i < browser.MaxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Handle(context.Background(), uploadRequest("x.csv", "data", "https://x.example/u"))
		}()
	}

	// Give them time to occupy the slots without finishing.
	time.Sleep(300 * time.Millisecond)

	start := time.Now()
	resp := s.Handle(context.Background(), uploadRequest("y.csv", "data", "https://x.example/u"))
	elapsed := time.Since(start)

	if !resp.Allow {
		t.Error("a request that found the channel saturated was denied")
	}
	if resp.Reason != browser.ReasonUnavailable {
		t.Errorf("reason = %q, want unavailable", resp.Reason)
	}
	if elapsed > time.Second {
		t.Errorf("a saturated channel took %v to answer; it queued instead of shedding, "+
			"which is the browser freeze the budget exists to prevent", elapsed)
	}
	wg.Wait()
}

// --- Extension health -------------------------------------------------------

func TestHelloRecordsTheExtension(t *testing.T) {
	s := newServer(&stubDecider{})

	if got := s.Stats(); !got.LastHello.IsZero() {
		t.Fatal("an extension that has never called is reported as having called")
	}

	resp := s.Handle(context.Background(), browser.Request{
		ID: 1, Kind: browser.KindHello, Browser: "chrome", ExtensionVersion: "1.2.3",
	})
	if !resp.Allow || resp.Reason != browser.ReasonAcknowledge {
		t.Fatalf("hello was answered %+v", resp)
	}

	got := s.Stats()
	if got.LastHello.IsZero() {
		t.Fatal("hello did not record the extension; a disabled extension would be invisible")
	}
	if got.Version != "1.2.3" || got.Browser != "chrome" {
		t.Errorf("stats = %+v, want the reported browser and version", got)
	}
	if got.Requests != 0 {
		t.Errorf("a hello counted as %d evaluated requests", got.Requests)
	}
}

func TestDeniedUploadsAreCounted(t *testing.T) {
	s := newServer(blockingDecider())
	s.Handle(context.Background(), uploadRequest("a.csv", "data", "https://x.example/u"))
	s.Handle(context.Background(), uploadRequest("b.csv", "data", "https://x.example/u"))

	got := s.Stats()
	if got.Requests != 2 || got.Denied != 2 {
		t.Fatalf("stats = %+v, want 2 requests and 2 denied", got)
	}
}

// --- Over a real connection -------------------------------------------------

func TestServeAnswersOverASocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := newServer(blockingDecider())
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-served:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not stop within 10s of cancellation")
		}
	})

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	if err := browser.WriteMessage(conn, uploadRequest("customers.csv", "data",
		"https://mail.personal.example/send")); err != nil {
		t.Fatal(err)
	}

	var resp browser.Response
	if err := browser.ReadMessage(conn, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Allow {
		t.Fatal("an applied block was allowed over the socket")
	}

	// The connection stays usable: a browser session asks many times.
	second := uploadRequest("other.csv", "data", "https://mail.personal.example/send")
	second.ID = 2
	if err := browser.WriteMessage(conn, second); err != nil {
		t.Fatal(err)
	}
	if err := browser.ReadMessage(conn, &resp); err != nil {
		t.Fatalf("the connection did not survive a second request: %v", err)
	}
	if resp.ID != 2 {
		t.Fatalf("second response id = %d, want 2", resp.ID)
	}
}

// A caller that sends rubbish gets an answer rather than silence. Silence makes
// the extension wait out its own timeout, which the user experiences as the
// browser freezing.
func TestGarbageOnTheSocketIsAnsweredNotIgnored(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := newServer(blockingDecider())
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		<-served
	})

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// A valid length, a body that is not JSON.
	body := []byte("this is not json")
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(body)))
	if _, err := conn.Write(append(header[:], body...)); err != nil {
		t.Fatal(err)
	}

	var resp browser.Response
	if err := browser.ReadMessage(conn, &resp); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, browser.ErrClosed) {
			t.Fatal("the agent closed without answering; the extension waits out its " +
				"timeout and the user sees the browser hang")
		}
		t.Fatal(err)
	}
	if !resp.Allow {
		t.Fatal("an unparseable request denied an upload")
	}
}

// --- Warn and justify -------------------------------------------------------

func warnDecider(message string) *stubDecider {
	return &stubDecider{result: browser.Result{
		Verdict: policy.Warn, Applied: false,
		Message: message, NotifyUser: true,
	}}
}

func justifyDecider() *stubDecider {
	return &stubDecider{result: browser.Result{
		Verdict: policy.Justify, Applied: true,
		Message: "Customer data leaving the network needs a reason.",
	}}
}

// TestWarnDeliversTheAuthorsMessageAndProceeds.
//
// Warn is nothing but the message. The policy author wrote it in the console,
// it was validated, compiled into the signed bundle and shipped to the
// endpoint, and until the endpoint learned to pass it on, a warn policy was a
// log policy with a different word next to it.
func TestWarnDeliversTheAuthorsMessageAndProceeds(t *testing.T) {
	const authored = "This looks like customer data. Use the secure portal."
	d := warnDecider(authored)

	resp := newServer(d).Handle(context.Background(),
		uploadRequest("customers.csv", "data", "https://mail.personal.example/send"))

	if !resp.Allow {
		t.Fatal("a warn stopped the upload; warn tells the user and lets it through")
	}
	if resp.Reason != browser.ReasonWarn {
		t.Errorf("reason = %q, want warn", resp.Reason)
	}
	if resp.Message != authored {
		t.Errorf("message = %q, want the policy author's own words %q", resp.Message, authored)
	}
	if len(d.recordedObs()) != 1 {
		t.Error("a warned upload was not recorded")
	}
}

// A policy that asked for no notification gets none. NotifyUser is a field an
// author sets deliberately, and overriding it would make the console lie.
func TestWarnWithoutNotifyUserSaysNothing(t *testing.T) {
	d := warnDecider("would have been shown")
	d.result.NotifyUser = false

	resp := newServer(d).Handle(context.Background(),
		uploadRequest("x.csv", "data", "https://x.example/u"))

	if !resp.Allow {
		t.Fatal("the upload was stopped")
	}
	if resp.Message != "" {
		t.Errorf("message = %q; the policy asked for no notification", resp.Message)
	}
}

// TestJustifyRefusesUntilAnswered is the shape of the control: the operation
// does not proceed on the first ask, and nothing is recorded yet, because the
// outcome depends on what the user does next.
func TestJustifyRefusesUntilAnswered(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://mail.personal.example/send")
	resp := s.Handle(context.Background(), req)

	if resp.Allow {
		t.Fatal("a justify let the upload through without asking anything")
	}
	if resp.Reason != browser.ReasonJustify {
		t.Fatalf("reason = %q, want justify", resp.Reason)
	}
	if resp.Message == "" {
		t.Error("the user was refused with no explanation of what to do about it")
	}
	if n := len(d.recordedObs()); n != 0 {
		t.Fatalf("%d events were recorded before the user answered; the outcome had not "+
			"happened yet", n)
	}
}

// The answer permits the upload and records exactly one event carrying the
// reason. One operation, one event.
func TestAJustificationPermitsAndIsRecordedOnce(t *testing.T) {
	const reason = "Quarterly reconciliation for CHG-4417, approved by Ops."
	d := justifyDecider()
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://mail.personal.example/send")
	if resp := s.Handle(context.Background(), req); resp.Allow {
		t.Fatal("the first ask should have refused")
	}

	answer := browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: reason}
	resp := s.Handle(context.Background(), answer)

	if !resp.Allow {
		t.Fatalf("a justified upload was still refused (%s)", resp.Reason)
	}
	if resp.Reason != browser.ReasonJustified {
		t.Errorf("reason = %q, want justified", resp.Reason)
	}

	recorded := d.recordedObs()
	if len(recorded) != 1 {
		t.Fatalf("%d events recorded for one upload, want exactly 1", len(recorded))
	}
	if recorded[0].Justification != reason {
		t.Errorf("recorded justification = %q, want %q", recorded[0].Justification, reason)
	}
	// The recorded event has to describe the upload that was refused, not the
	// bare answer message -- which carries no file, no content and no origin.
	if recorded[0].Object.Path != "customers.csv" {
		t.Errorf("the recorded event describes %q, not the upload that was refused",
			recorded[0].Object.Path)
	}
}

// Declining is an outcome too, and the more interesting one: somebody was about
// to send customer data somewhere, was asked why, and thought better of it.
func TestDecliningIsRefusedAndStillRecorded(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://mail.personal.example/send")
	s.Handle(context.Background(), req)

	resp := s.Handle(context.Background(),
		browser.Request{ID: req.ID, Kind: browser.KindUpload, Declined: true})

	if resp.Allow {
		t.Fatal("the user refused to give a reason and the upload went anyway")
	}
	if resp.Reason != browser.ReasonDeclined {
		t.Errorf("reason = %q, want declined", resp.Reason)
	}

	recorded := d.recordedObs()
	if len(recorded) != 1 || !recorded[0].Declined {
		t.Fatalf("a declined prompt recorded %+v; that they were asked and refused is "+
			"the finding", recorded)
	}
}

// A justification for a prompt that was never raised must not talk the agent
// into permitting an upload it has not evaluated.
func TestAnUnmatchedJustificationIsRefused(t *testing.T) {
	d := justifyDecider()
	resp := newServer(d).Handle(context.Background(), browser.Request{
		ID: 999, Kind: browser.KindUpload, Justification: "please",
	})

	if resp.Allow {
		t.Fatal("an answer to a question nobody asked permitted an upload")
	}
	if len(d.recordedObs()) != 0 {
		t.Error("an unmatched justification recorded an event")
	}
}

// The same prompt cannot be answered twice: the second answer would record the
// same operation again and inflate the incident it belongs to.
func TestAPromptCanOnlyBeAnsweredOnce(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://x.example/u")
	s.Handle(context.Background(), req)

	first := s.Handle(context.Background(),
		browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: "reason one"})
	second := s.Handle(context.Background(),
		browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: "reason two"})

	if !first.Allow {
		t.Fatal("the first answer was refused")
	}
	if second.Allow {
		t.Error("the same prompt was answered twice and permitted twice")
	}
	if n := len(d.recordedObs()); n != 1 {
		t.Errorf("%d events recorded for one upload, want 1", n)
	}
}

// An unanswered prompt holds the content that was being uploaded, so a page
// that fires many and answers none must not pin the agent's memory.
func TestUnansweredPromptsAreBounded(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	for i := 0; i < browser.MaxPendingPrompts+8; i++ {
		req := uploadRequest("customers.csv", "data", "https://x.example/u")
		req.ID = uint64(i + 1)
		s.Handle(context.Background(), req)
	}

	// Past the ceiling the answer is an allow, not a refusal: shedding is the
	// honest outcome, and refusing uploads over bookkeeping is not.
	req := uploadRequest("late.csv", "data", "https://x.example/u")
	req.ID = 100000
	if resp := s.Handle(context.Background(), req); !resp.Allow {
		t.Error("a request that arrived past the prompt ceiling was refused")
	}
}

// A prompt nobody answers expires, and the operation stays refused -- it was
// never permitted, so nothing is lost by continuing not to permit it.
func TestAnExpiredPromptCannotBeAnswered(t *testing.T) {
	now := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	d := justifyDecider()
	s := browser.New(browser.Options{
		Decider: d,
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return now },
	})

	req := uploadRequest("customers.csv", "data", "https://x.example/u")
	s.Handle(context.Background(), req)

	now = now.Add(browser.PromptTTL + time.Minute)

	resp := s.Handle(context.Background(),
		browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: "eventually"})
	if resp.Allow {
		t.Fatal("an expired prompt was answered and the upload permitted")
	}
	// The attempt itself is recorded once, as declined: the upload never
	// happened. The late answer adds nothing -- its reason was not accepted.
	recorded := d.recordedObs()
	if len(recorded) != 1 || !recorded[0].Declined || recorded[0].Justification != "" {
		t.Fatalf("recorded %+v, want the abandoned attempt once, declined, with no reason", recorded)
	}
}

// Somebody tried to upload customer data, was asked why, and walked away --
// closed the tab, the dialog, the laptop. The upload never happened, and the
// attempt is exactly what a security team needs to see. It used to vanish
// when the prompt expired. Now the minute sweep records it as declined.
func TestAnAbandonedPromptIsRecordedAsDeclined(t *testing.T) {
	now := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	d := justifyDecider()
	s := browser.New(browser.Options{
		Decider: d,
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return now },
	})

	req := uploadRequest("patients.xlsx", "data", "https://drive.example/upload")
	s.Handle(context.Background(), req)

	if n := s.SweepExpired(); n != 0 || len(d.recordedObs()) != 0 {
		t.Fatalf("a prompt still within its time was swept (%d) or recorded", n)
	}

	now = now.Add(browser.PromptTTL + time.Second)
	if n := s.SweepExpired(); n != 1 {
		t.Fatalf("swept %d prompts, want the one abandoned", n)
	}
	recorded := d.recordedObs()
	if len(recorded) != 1 || !recorded[0].Declined || recorded[0].Object.Path != "patients.xlsx" {
		t.Fatalf("recorded %+v, want the abandoned upload of patients.xlsx, declined", recorded)
	}
	if n := s.SweepExpired(); n != 0 || len(d.recordedObs()) != 1 {
		t.Error("an abandoned prompt was recorded twice")
	}
}

// A justification long enough to be a payload is truncated. This field is the
// one place a caller can push free text into the event store through a channel
// built to keep content out of it.
func TestAnOversizedJustificationIsTruncated(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://x.example/u")
	s.Handle(context.Background(), req)

	s.Handle(context.Background(), browser.Request{
		ID: req.ID, Kind: browser.KindUpload,
		Justification: strings.Repeat("A", browser.MaxJustificationBytes*3),
	})

	recorded := d.recordedObs()
	if len(recorded) != 1 {
		t.Fatalf("recorded %d events", len(recorded))
	}
	if len(recorded[0].Justification) > browser.MaxJustificationBytes {
		t.Errorf("justification stored %d bytes, want at most %d",
			len(recorded[0].Justification), browser.MaxJustificationBytes)
	}
}

// Quarantine stops the operation. It is in the policy editor, it is in the
// verdict list, and until Verdict.Blocks existed the endpoint let it through:
// the file was not blocked, was not moved, and the console called it enforced.
func TestQuarantineStopsTheUpload(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Quarantine, Applied: true}}
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("customers.csv", "data", "https://x.example/u"))

	if resp.Allow {
		t.Fatal("a quarantine verdict permitted the upload")
	}
}

// --- The AI assistant channel -----------------------------------------------

func promptRequest(text, page string) browser.Request {
	return browser.Request{
		ID: 1, Kind: browser.KindPrompt,
		PageURL: page,
		Content: base64.StdEncoding.EncodeToString([]byte(text)),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}
}

// TestAPromptIsItsOwnChannel. ai_prompt has existed in the policy model, the
// ingest allowlist and the risk table since before anything produced it -- and
// it carries a different weight from browser_upload, so folding prompts into
// that channel would silently score them wrong as well as describe them wrong.
func TestAPromptIsItsOwnChannel(t *testing.T) {
	d := &stubDecider{}
	newServer(d).Handle(context.Background(),
		promptRequest("here is a customer list", "https://chatgpt.com/c/abc"))

	obs, ok := d.last()
	if !ok {
		t.Fatal("nothing was evaluated")
	}
	if obs.Channel != collector.ChannelAIPrompt {
		t.Errorf("channel = %q, want ai_prompt", obs.Channel)
	}
	if obs.Operation != collector.OpPrompt {
		t.Errorf("operation = %q, want prompt", obs.Operation)
	}
	if obs.Destination.Domain != "chatgpt.com" {
		t.Errorf("destination = %q, want the assistant's host", obs.Destination.Domain)
	}
}

// A blocked prompt is refused before it is sent, which is the whole point:
// once it reaches the model it cannot be recalled.
func TestABlockedPromptIsRefused(t *testing.T) {
	resp := newServer(blockingDecider()).Handle(context.Background(),
		promptRequest("aadhaar 2234 5678 9012", "https://chatgpt.com/"))

	if resp.Allow {
		t.Fatal("a prompt carrying restricted data was allowed through")
	}
	if resp.Reason != browser.ReasonPolicyDeny {
		t.Errorf("reason = %q, want policy_deny", resp.Reason)
	}
}

// A redact verdict answers with the masked content rather than a deny -- the
// distinguishing feature of this outcome, and the reason AI DLP has it at all:
// a bank that blocks every prompt touching a customer record teaches its staff
// to stop using the sanctioned assistant.
func TestARedactedPromptIsAllowedWithMaskedContent(t *testing.T) {
	d := &stubDecider{result: browser.Result{
		Verdict:         policy.Block,
		Applied:         true,
		RedactedContent: "aadhaar XXXXXXXX9012",
		Message:         "Masked before sending.",
	}}
	resp := newServer(d).Handle(context.Background(),
		promptRequest("aadhaar 2234 5678 9012", "https://chatgpt.com/"))

	if !resp.Allow {
		t.Fatal("a redacted prompt was refused; the whole point is that it is sent, masked")
	}
	if resp.Reason != browser.ReasonRedacted {
		t.Errorf("reason = %q, want redacted", resp.Reason)
	}
	if resp.Message != "Masked before sending." {
		t.Errorf("message = %q, want the policy author's message", resp.Message)
	}
	got, err := base64.StdEncoding.DecodeString(resp.RedactedContent)
	if err != nil {
		t.Fatalf("redacted_content did not decode: %v", err)
	}
	if string(got) != "aadhaar XXXXXXXX9012" {
		t.Errorf("redacted content = %q, want the masked text", got)
	}
}

// The kill switch outranks redaction: rewriting what a user sends is acting on
// a tenant's policy, and "suppressed" means this tenant's policies do not act
// today. A suppressed decision gets the unmodified content and an ordinary
// allow, the same as every other verdict does while suppressed.
func TestASuppressedRedactDecisionIsNotRewritten(t *testing.T) {
	d := &stubDecider{result: browser.Result{
		Verdict:         policy.Block,
		Applied:         false,
		Suppressed:      true,
		RedactedContent: "aadhaar XXXXXXXX9012",
	}}
	resp := newServer(d).Handle(context.Background(),
		promptRequest("aadhaar 2234 5678 9012", "https://chatgpt.com/"))

	if !resp.Allow {
		t.Fatal("a suppressed decision was refused")
	}
	if resp.Reason != browser.ReasonSuppressed {
		t.Errorf("reason = %q, want suppressed", resp.Reason)
	}
	if resp.RedactedContent != "" {
		t.Error("a suppressed decision carried redacted content; the kill switch must not rewrite anything")
	}
}

// TestASanitizedUploadIsAllowedWithTheDisarmedFile mirrors
// TestARedactedPromptIsAllowedWithMaskedContent for the other
// content-rewriting modifier.
func TestASanitizedUploadIsAllowedWithTheDisarmedFile(t *testing.T) {
	d := &stubDecider{result: browser.Result{
		Verdict:          policy.Block,
		Applied:          true,
		SanitizedContent: []byte("disarmed docx bytes"),
		Message:          "Macros removed before sending.",
	}}
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("invoice.docm", "macro-laden docx bytes", "https://vendor-portal.example/upload"))

	if !resp.Allow {
		t.Fatal("a sanitized upload was refused; the whole point is that it is sent, disarmed")
	}
	if resp.Reason != browser.ReasonSanitized {
		t.Errorf("reason = %q, want sanitized", resp.Reason)
	}
	if resp.Message != "Macros removed before sending." {
		t.Errorf("message = %q, want the policy author's message", resp.Message)
	}
	got, err := base64.StdEncoding.DecodeString(resp.SanitizedContent)
	if err != nil {
		t.Fatalf("sanitized_content did not decode: %v", err)
	}
	if string(got) != "disarmed docx bytes" {
		t.Errorf("sanitized content = %q, want the disarmed bytes", got)
	}
}

// TestASuppressedSanitizeDecisionIsNotRewritten is
// TestASuppressedRedactDecisionIsNotRewritten's counterpart: the kill switch
// means a tenant's policies do not act today, and rewriting what leaves the
// endpoint is acting on one.
func TestASuppressedSanitizeDecisionIsNotRewritten(t *testing.T) {
	d := &stubDecider{result: browser.Result{
		Verdict:          policy.Block,
		Applied:          false,
		Suppressed:       true,
		SanitizedContent: []byte("disarmed docx bytes"),
	}}
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("invoice.docm", "macro-laden docx bytes", "https://vendor-portal.example/upload"))

	if !resp.Allow {
		t.Fatal("a suppressed decision was refused")
	}
	if resp.Reason != browser.ReasonSuppressed {
		t.Errorf("reason = %q, want suppressed", resp.Reason)
	}
	if resp.SanitizedContent != "" {
		t.Error("a suppressed decision carried sanitized content; the kill switch must not rewrite anything")
	}
}

// The justify flow works on prompts too. Blocking an assistant outright is what
// makes people use their phone instead; asking why is what keeps the work
// visible.
func TestAPromptCanBeJustified(t *testing.T) {
	d := justifyDecider()
	s := newServer(d)

	req := promptRequest("summarise this account history", "https://claude.ai/chat/x")
	if resp := s.Handle(context.Background(), req); resp.Allow {
		t.Fatal("the first ask should have refused")
	}

	resp := s.Handle(context.Background(), browser.Request{
		ID: req.ID, Kind: browser.KindPrompt,
		Justification: "Redacted extract, approved under CHG-9001.",
	})
	if !resp.Allow {
		t.Fatalf("a justified prompt was still refused (%s)", resp.Reason)
	}

	recorded := d.recordedObs()
	if len(recorded) != 1 {
		t.Fatalf("%d events recorded for one prompt, want 1", len(recorded))
	}
	if recorded[0].Channel != collector.ChannelAIPrompt {
		t.Errorf("the recorded event is on channel %q, not ai_prompt", recorded[0].Channel)
	}
	if recorded[0].Justification == "" {
		t.Error("the recorded prompt event carries no justification")
	}
}

// --- Which hosts count as assistants ----------------------------------------

func TestAssistantMatchingIsAnchoredOnALabelBoundary(t *testing.T) {
	hosts := []string{"chatgpt.com", "claude.ai"}

	for _, h := range []string{"chatgpt.com", "CHATGPT.COM", "eu.chatgpt.com", "claude.ai"} {
		if !browser.IsAssistant(h, hosts) {
			t.Errorf("%q was not recognised as an assistant", h)
		}
	}
	// The bug a plain HasSuffix would have: any domain could opt itself in by
	// ending with the right letters.
	for _, h := range []string{"notchatgpt.com", "evil-claude.ai", "chatgpt.com.attacker.example", ""} {
		if browser.IsAssistant(h, hosts) {
			t.Errorf("%q was treated as an assistant", h)
		}
	}
}

// The list rides the hello so a newly sanctioned assistant is watched on the
// next browser start rather than after a store review.
func TestTheHelloCarriesTheAssistantList(t *testing.T) {
	resp := newServer(&stubDecider{}).Handle(context.Background(),
		browser.Request{ID: 1, Kind: browser.KindHello, Browser: "chrome"})

	if len(resp.AssistantHosts) == 0 {
		t.Fatal("the hello carried no assistant list; the extension would only ever " +
			"watch the hosts baked into its own build")
	}
	var sawChatGPT bool
	for _, h := range resp.AssistantHosts {
		if h == "chatgpt.com" {
			sawChatGPT = true
		}
	}
	if !sawChatGPT {
		t.Errorf("the default list does not include chatgpt.com: %v", resp.AssistantHosts)
	}
}

// A deployment that configures its own list gets it, so an internal LLM can be
// watched without a release.
func TestAConfiguredAssistantListReplacesTheDefault(t *testing.T) {
	s := browser.New(browser.Options{
		Decider:        &stubDecider{},
		Log:            slog.New(slog.DiscardHandler),
		Now:            func() time.Time { return time.Now() },
		AssistantHosts: []string{"llm.alpha-bank.example"},
	})

	resp := s.Handle(context.Background(),
		browser.Request{ID: 1, Kind: browser.KindHello})

	if len(resp.AssistantHosts) != 1 || resp.AssistantHosts[0] != "llm.alpha-bank.example" {
		t.Fatalf("assistant hosts = %v, want the configured list", resp.AssistantHosts)
	}
}

// Only responses to a hello carry the list. Repeating it on every verdict would
// put a few hundred bytes on the path that is holding a user's keystroke.
func TestOnlyTheHelloCarriesTheAssistantList(t *testing.T) {
	resp := newServer(&stubDecider{}).Handle(context.Background(),
		promptRequest("hello", "https://chatgpt.com/"))
	if len(resp.AssistantHosts) != 0 {
		t.Errorf("a verdict response carried the assistant list: %v", resp.AssistantHosts)
	}
}

// --- AI response inspection --------------------------------------------------

func responseRequest(text, page string) browser.Request {
	return browser.Request{
		ID: 1, Kind: browser.KindResponse,
		PageURL: page,
		Content: base64.StdEncoding.EncodeToString([]byte(text)),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}
}

// A response is its own channel, the mirror of TestAPromptIsItsOwnChannel: the
// direction, not just the presence of content, is what a policy author and the
// risk model both need to tell apart.
func TestAResponseIsItsOwnChannel(t *testing.T) {
	d := &stubDecider{}
	newServer(d).Handle(context.Background(),
		responseRequest("here is another customer's file", "https://rag-assistant.internal.example/c/1"))

	obs, ok := d.last()
	if !ok {
		t.Fatal("nothing was evaluated")
	}
	if obs.Channel != collector.ChannelAIResponse {
		t.Errorf("channel = %q, want ai_response", obs.Channel)
	}
	if obs.Operation != collector.OpResponse {
		t.Errorf("operation = %q, want response", obs.Operation)
	}
}

// The defining property of this kind: unlike a prompt, a response has already
// rendered by the time this fires, so there is nothing left to hold. A block
// verdict is recorded as a finding, not enforced as a denial -- Allow stays
// true, and the reason tells the extension there is something to show, not
// that anything was stopped.
func TestABlockedResponseIsAllowedButFlagged(t *testing.T) {
	resp := newServer(blockingDecider()).Handle(context.Background(),
		responseRequest("aadhaar 2234 5678 9012", "https://rag-assistant.internal.example/"))

	if !resp.Allow {
		t.Fatal("a response verdict refused the request; there was nothing left to prevent")
	}
	if resp.Reason != browser.ReasonFlagged {
		t.Errorf("reason = %q, want flagged", resp.Reason)
	}
	if resp.Message == "" {
		t.Error("a flagged response carried no message")
	}
}

// Quarantine blocks the same way Block does (policy.Verdict.Blocks), so it
// must be flagged, not refused, for the same reason.
func TestAQuarantinedResponseIsAllowedButFlagged(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Quarantine, Applied: true}}
	resp := newServer(d).Handle(context.Background(), responseRequest("x", "https://rag.example/"))

	if !resp.Allow {
		t.Fatal("a quarantined response refused the request")
	}
	if resp.Reason != browser.ReasonFlagged {
		t.Errorf("reason = %q, want flagged", resp.Reason)
	}
}

// Warn on a response behaves exactly as it does on a prompt: the user is told
// and nothing waits for them, because nothing here was ever going to wait.
func TestAWarnedResponseDeliversTheMessage(t *testing.T) {
	d := &stubDecider{result: browser.Result{
		Verdict: policy.Warn, NotifyUser: true, Message: "This response touches a customer record.",
	}}
	resp := newServer(d).Handle(context.Background(), responseRequest("x", "https://rag.example/"))

	if !resp.Allow {
		t.Fatal("a warn verdict refused the request")
	}
	if resp.Reason != browser.ReasonWarn {
		t.Errorf("reason = %q, want warn", resp.Reason)
	}
	if resp.Message != "This response touches a customer record." {
		t.Errorf("message = %q, want the policy author's message", resp.Message)
	}
}

// An allow or log verdict is unremarkable: no reason beyond the default, no
// message, nothing for the extension to show.
func TestAnUnremarkableResponseIsPlainlyAllowed(t *testing.T) {
	resp := newServer(&stubDecider{}).Handle(context.Background(),
		responseRequest("nothing sensitive here", "https://rag.example/"))

	if !resp.Allow {
		t.Fatal("an unremarkable response was refused")
	}
	if resp.Reason != browser.ReasonAllowed {
		t.Errorf("reason = %q, want allowed", resp.Reason)
	}
	if resp.Message != "" {
		t.Errorf("message = %q, want none", resp.Message)
	}
}

// The kill switch outranks a flagged finding the same way it outranks
// redaction: "suppressed" means this tenant's policies do not act today, and a
// response channel has no enforcement to suspend in the first place, only the
// flagged-vs-plain distinction this reports as suppressed instead of silently
// picking one.
func TestASuppressedResponseIsReportedAsSuppressed(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Block, Applied: false, Suppressed: true}}
	resp := newServer(d).Handle(context.Background(), responseRequest("x", "https://rag.example/"))

	if !resp.Allow {
		t.Fatal("a suppressed response was refused")
	}
	if resp.Reason != browser.ReasonSuppressed {
		t.Errorf("reason = %q, want suppressed", resp.Reason)
	}
}

// A flagged response must never be counted as a denial: nothing about content
// already on the user's screen was actually refused, and the heartbeat's
// Denied counter would otherwise tell an operator that uploads are being
// stopped when none were.
func TestAFlaggedResponseIsNotCountedAsDenied(t *testing.T) {
	s := newServer(blockingDecider())
	s.Handle(context.Background(), responseRequest("aadhaar 2234 5678 9012", "https://rag.example/"))

	if got := s.Stats().Denied; got != 0 {
		t.Errorf("Denied = %d, want 0 -- a flagged response was not an actual denial", got)
	}
}

// The reasons a policy author listed ride out on the justify ask, so the
// extension can offer them as choices; the reason picked comes back as an
// ordinary justification and is recorded exactly as typed ones are.
func TestJustifyOffersThePolicysReasons(t *testing.T) {
	reasons := []string{"Business need, approved by manager", "False positive"}
	d := &stubDecider{result: browser.Result{Verdict: policy.Justify, Applied: true, Reasons: reasons}}
	s := newServer(d)

	req := uploadRequest("customers.csv", "data", "https://mail.personal.example/send")
	resp := s.Handle(context.Background(), req)
	if resp.Reason != browser.ReasonJustify {
		t.Fatalf("reason = %q, want justify", resp.Reason)
	}
	if strings.Join(resp.Reasons, "|") != strings.Join(reasons, "|") {
		t.Fatalf("the ask offered %q, want the policy's %q in order", resp.Reasons, reasons)
	}

	answer := browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: reasons[1]}
	if got := s.Handle(context.Background(), answer); !got.Allow || len(got.Reasons) != 0 {
		t.Fatalf("the answer was %+v; want an allow that offers nothing further", got)
	}
	recorded := d.recordedObs()
	if len(recorded) != 1 || recorded[0].Justification != reasons[1] {
		t.Fatalf("recorded %+v, want one event carrying the chosen reason", recorded)
	}
}

// A policy that lists no reasons asks for free text exactly as before: the
// response carries no reasons field at all.
func TestJustifyWithoutReasonsOffersNone(t *testing.T) {
	d := justifyDecider()
	resp := newServer(d).Handle(context.Background(),
		uploadRequest("customers.csv", "data", "https://mail.personal.example/send"))
	if len(resp.Reasons) != 0 {
		t.Fatalf("a policy with no reasons offered %q", resp.Reasons)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "reasons") {
		t.Fatalf("an older extension's wire format changed: %s", raw)
	}
}
