package browser

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Budget is how long the agent may take to answer one request.
//
// The user is waiting on a click while this runs, so it is short. It is also
// the reason the extension's own timeout must be longer: whichever side gives
// up first decides the outcome, and the agent giving up first means the answer
// is ours -- a logged allow -- rather than the extension's guess.
const Budget = 3 * time.Second

// MaxInFlight bounds concurrent evaluations. A page that fires fifty paste
// events must not be able to start fifty content inspections on a laptop.
const MaxInFlight = 16

// Result is what the decision loop concluded.
type Result struct {
	// Verdict is the policy verdict: allow, log, warn, justify, block.
	Verdict policy.Verdict
	// Applied is whether the endpoint should actually enforce it. Monitor mode
	// and the kill switch both produce a block that is not applied.
	Applied bool
	// Suppressed distinguishes a deliberate stand-down from an agent that could
	// not decide, so an incident timeline can tell them apart.
	Suppressed bool
	// Message is what the policy author wrote for the user, and NotifyUser is
	// whether they asked for it to be shown. Warn is nothing but these two.
	Message    string
	NotifyUser bool
	// Reasons are the business reasons a Justify prompt offers as choices.
	// Empty means the prompt asks for free text only, as it always has.
	Reasons []string
	// RedactedContent is set when the matched policy asked to mask sensitive
	// spans rather than only apply Verdict wholesale, and something matched.
	// Its presence, not Verdict, is what tells Handle to answer with the
	// masked content instead of an allow/deny -- a Block paired with this
	// still reaches here as Block, because redaction is a property of the
	// content that goes out, not a different verdict.
	RedactedContent string
	// SanitizedContent is set when the matched policy asked to strip embedded
	// macros rather than only apply Verdict wholesale, and cdr.Sanitize found
	// something to remove. Its presence, like RedactedContent's, is what
	// tells Handle to answer with the disarmed file instead of an
	// allow/deny.
	SanitizedContent []byte

	// PolicyID and PolicyName identify the deciding policy; DataTypes are
	// the kinds of data it was about, in plain words; Instead and
	// ApprovedAITool are its "do this instead" line and sanctioned AI tool.
	// What a prompt shows the person -- see explained in exceptions.go.
	PolicyID       string
	PolicyName     string
	DataTypes      []string
	Instead        string
	ApprovedAITool string
	// Translations and PolicyLink are the policy's message in other
	// languages and its data-handling policy link.
	Translations map[string]string
	PolicyLink   string

	// EventID is the id of the event this decision recorded, empty when
	// nothing was recorded yet (a justify or approve prompt still waiting).
	// What a "Report as false positive" click refers to; see fpreport.go.
	EventID string
	// Coaching is the notes the message links to; see internal/coaching.
	Coaching []coaching.Note
	// NoticeURL is the tenant's employee notice; see Response.NoticeURL.
	NoticeURL string
	// ProductName and BrandColor: see Response.ProductName.
	ProductName string
	BrandColor  string

	// Settle, when set, must be called once with whether the operation this
	// decision was for went ahead: it spends the single-use exception the
	// decision claimed ("approve once"), or gives it back. Nil when the
	// decision holds none. See settle.
	Settle func(taken bool)
}

// settle settles r once the server knows whether its operation went ahead:
// an answer that allowed it, sent in time. Every Result from the decider
// is settled exactly once, refused and abandoned ones included, so a
// single-use grant is spent only on the operation it allowed.
func settle(r Result, taken bool) {
	if r.Settle != nil {
		r.Settle(taken)
	}
}

// Decider evaluates an observation and records the event it produced -- with
// one exception, which is why this is a single method rather than two.
//
// A justify verdict with no answer yet is decided but not recorded: the outcome
// depends on the person at the keyboard, and spooling before they answer either
// records something that has not happened or, once they do, records the same
// operation twice. That rule lives in the implementation, where the verdict is
// known, rather than in a caller that would have to evaluate the content once
// to find out and a second time to record it.
// The context carries the channel's decision budget: a decider that still
// finishes after it expired is answering an operation the channel already
// let through on a timeout, and records itself as such (see
// protocol.VerdictSummary.AnsweredByTimeout).
type Decider interface {
	Evaluate(ctx context.Context, obs collector.Observation) (Result, error)
}

// Options configure a Server.
type Options struct {
	Decider Decider
	Log     *slog.Logger
	Now     func() time.Time
	// AssistantHosts overrides DefaultAssistantHosts. Empty means the default,
	// so a deployment that never configures it still watches the well-known
	// assistants rather than none.
	AssistantHosts []string
	// AIAssistantEnabled gates the AI-assistant-specific channels (the
	// ai_prompt paid add-on): prompts into and responses from an assistant.
	// It is consulted live so a bundle that turns the feature on or off takes
	// effect on the next request rather than at restart. Nil means always on
	// (a test or embedding that does not wire gating keeps today's behaviour);
	// the agent wires it to policycache.FeatureOn("dlp","ai_prompt"), which
	// fails closed with no verified bundle.
	//
	// This gate withholds ONLY the assistant channels. The base web-channel
	// enforcement -- uploads and pastes into ordinary pages (KindUpload,
	// KindPaste) -- is never gated by it, so the core DLP path stays fail-open
	// (ADR-0004) while only the paid add-on is withheld.
	AIAssistantEnabled func() bool

	// Exceptions verifies offline exception codes and holds the notices
	// about exception requests (exception_codes.go). Nil turns both off.
	Exceptions ExceptionDesk
}

// Server answers the browser host.
type Server struct {
	opt Options
	sem chan struct{}

	requests  atomic.Int64
	denied    atomic.Int64
	failures  atomic.Int64
	missed    atomic.Int64 // DLP-4: checks the extension allowed while away
	lastHello atomic.Int64 // unix seconds; 0 means the extension has never called

	mu      sync.RWMutex
	browser string
	version string

	// pending holds operations waiting on a justification. See pending.go.
	pendingMu sync.Mutex
	pending   map[promptKey]pendingPrompt

	// approvals holds what is known about a remote-approval decision, keyed
	// by content; approvalFilings is what the agent's background loop drains
	// to actually ask the control plane. See approvals.go.
	approvalMu      sync.Mutex
	approvals       map[string]approvalState
	approvalFilings chan ApprovalFiling

	// offers holds the prompts that may still ask for an exception, keyed
	// by the token each one was given. See exceptions.go.
	offerMu sync.Mutex
	offers  map[string]exceptionOffer

	// reports holds the messages that may still be reported as a false
	// positive, keyed by token; reportFilings is what the agent's
	// background loop drains. See fpreport.go.
	reportMu      sync.Mutex
	reports       map[string]reportOffer
	reportFilings chan FalsePositiveFiling
}

func New(opt Options) *Server {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Server{
		opt:             opt,
		sem:             make(chan struct{}, MaxInFlight),
		pending:         make(map[promptKey]pendingPrompt, MaxPendingPrompts),
		approvals:       make(map[string]approvalState),
		approvalFilings: make(chan ApprovalFiling, MaxPendingApprovalFilings),
		offers:          make(map[string]exceptionOffer),
		reports:         make(map[string]reportOffer),
		reportFilings:   make(chan FalsePositiveFiling, MaxPendingReports),
	}
}

// Stats are the counters the heartbeat reports.
type Stats struct {
	Requests int64
	Denied   int64
	Failures int64
	// Missed is how many checks the extension reported having allowed while
	// it could not reach the agent (DLP-4).
	Missed int64
	// LastHello is when the extension last announced itself. Zero means never,
	// which is how "the extension is not installed" and "the extension was
	// disabled an hour ago" become different facts in the console.
	LastHello time.Time
	Browser   string
	Version   string
}

func (s *Server) Stats() Stats {
	s.mu.RLock()
	browser, version := s.browser, s.version
	s.mu.RUnlock()

	var hello time.Time
	if unix := s.lastHello.Load(); unix != 0 {
		hello = time.Unix(unix, 0).UTC()
	}
	return Stats{
		Requests: s.requests.Load(), Denied: s.denied.Load(),
		Failures: s.failures.Load(), Missed: s.missed.Load(), LastHello: hello,
		Browser: browser, Version: version,
	}
}

// Serve accepts host connections until ctx ends.
//
// Shaped like verdict.Serve deliberately, including the deferred wg.Wait: a
// handler that is still spooling an event when the listener closes has to
// finish, or the record of a block goes missing at exactly the moment the
// machine is shutting down.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	// An unanswered justify prompt is recorded when it expires, whether or
	// not anything else ever happens on this channel again.
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.SweepExpired()
			}
		}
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveConn(ctx, conn)
		}()
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	// A panic here must not take the agent down. This is code that parses input
	// from a process the user controls, which makes it the most likely place
	// for one and the least acceptable place to let it propagate.
	defer func() {
		if v := recover(); v != nil {
			s.failures.Add(1)
			s.opt.Log.Error("browser connection panicked", "panic", v)
		}
	}()

	// Who is asking, as the listener established it from the kernel. Every
	// request on this connection is attributed to that account and no other,
	// and its answers go back on this connection only. See peer.go.
	if peer, ok := PeerOf(conn); ok {
		ctx = withPeer(ctx, peer)
	}

	for {
		if ctx.Err() != nil {
			return
		}

		var req Request
		if err := ReadMessage(conn, &req); err != nil {
			if !isBenign(err) {
				s.failures.Add(1)
				s.opt.Log.Debug("browser request unreadable", "err", err)
				// Answered rather than dropped. The extension is holding a
				// click; silence makes it wait out its own timeout, and a
				// user's browser freezing for three seconds is how an agent
				// gets uninstalled.
				_ = WriteMessage(conn, Response{Allow: true, Reason: ReasonMalformed})
			}
			return
		}

		if err := WriteMessage(conn, s.Handle(ctx, req)); err != nil {
			s.opt.Log.Debug("browser response unwritable", "err", err)
			return
		}
	}
}

func isBenign(err error) bool {
	return err == ErrClosed || strings.Contains(err.Error(), "use of closed network connection")
}

// Handle answers one request.
//
// Every path that is not a clean policy decision allows. That is the same rule
// the enforcement shim follows and it is here for the same reason: this code
// sits between a user and their browser, and a bug in it that denies is a bank
// whose staff cannot attach a document to anything.
func (s *Server) Handle(ctx context.Context, req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonAllowed}

	if req.Kind == KindHello {
		s.lastHello.Store(s.opt.Now().Unix())
		s.mu.Lock()
		s.browser, s.version = req.Browser, req.ExtensionVersion
		s.mu.Unlock()
		resp.Reason = ReasonAcknowledge
		// The authoritative assistant list rides the hello, so a newly
		// sanctioned LLM is watched on the next browser start rather than
		// after a store review.
		resp.AssistantHosts = s.assistantHosts()
		return resp
	}

	// Somebody who was just stopped asking for an exception. No content and
	// no evaluation: it is resolved against the offer the earlier answer made.
	if req.Kind == KindException {
		return s.requestException(ctx, req)
	}
	// Somebody saying the policy got it wrong, against the report offer the
	// earlier answer made; an offline exception code; and the outcome of
	// earlier requests. None carries content.
	switch req.Kind {
	case KindFalsePositive:
		return s.reportFalsePositive(req)
	case KindExceptionCode:
		return s.redeemCode(req)
	case KindNotices:
		return s.exceptionNotices(req)
	case KindMissed:
		return s.recordMissed(ctx, req)
	}

	// An answer to a question this server already asked. It carries no content,
	// only the user's decision, so it is resolved against the observation held
	// from the first message rather than re-evaluated from scratch.
	if req.Justification != "" || req.Declined {
		return s.resolveJustification(ctx, req)
	}

	s.requests.Add(1)

	obs, ok := s.observe(req)
	if !ok {
		resp.Reason = ReasonMalformed
		return resp
	}
	// The kernel's answer, never the extension's. On a connection nobody
	// identified (Windows, a test listener) the agent's default still applies.
	if peer, ok := peerFrom(ctx); ok {
		obs.Actor.User = peer.User
		if peer.SID != "" {
			obs.Actor.SID = peer.SID
		}
	}

	// A remote approver's decision, if one is already known for this exact
	// content, has to be on obs before decide() runs: decide() is what
	// records the event, and an approved or denied outcome is recorded on
	// the attempt that learns it, the same way resolveJustification sets
	// Justification or Declined before its own call to Evaluate. Computed
	// before the verdict is known because the dedupe key depends only on the
	// content and the person, never on what policy makes of it.
	dedupeKey := approvalDedupeKey(obs)
	if state, ok := s.approvalStateFor(dedupeKey); ok {
		switch state.status {
		case approvalStatusApproved:
			obs.Approved = true
		case approvalStatusDenied:
			obs.ApprovalDenied = true
		}
	}

	// Admission control before the work, not a queue in front of it. Waiting
	// for a slot would turn a burst into the exact browser freeze this budget
	// exists to prevent; allowing is the honest outcome and it is counted.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.failures.Add(1)
		s.opt.Log.Warn("browser channel saturated; allowing", "in_flight", MaxInFlight)
		resp.Reason = ReasonUnavailable
		return resp
	}

	result, err := s.decide(ctx, obs)
	if err != nil {
		s.failures.Add(1)
		s.opt.Log.Warn("browser evaluation failed; allowing", "err", err)
		resp.Reason = ReasonUnavailable
		return resp
	}

	// A response has already rendered by the time this runs, so none of the
	// branches below apply to it: there is no content left to redact or
	// sanitize, no user to hold a connection open and ask for a reason, and
	// no approver whose answer this request could still wait on -- every one
	// of those assumes an operation still in flight. Answered on its own,
	// separately from the switch that follows, rather than threading a kind
	// check through each of those branches: policy publish-time validation
	// (redactSafeChannels, sanitizeSafeChannels, approvalSafeChannels in
	// internal/server/api/policies.go) already refuses redact_content,
	// sanitize_attachment and approve on the ai_response channel, so
	// RedactedContent and SanitizedContent are never populated here in
	// practice -- this branch is what makes that refusal load-bearing
	// instead of merely documented.
	//
	// Allow stays true and s.denied is never incremented in any branch here:
	// that counter means an operation was actually refused, and nothing
	// about a response already on the user's screen was.
	if req.Kind == KindResponse {
		// Already on the screen: nothing was held back for this decision.
		settle(result, true)
		resp.Allow = true
		switch {
		case result.Suppressed:
			resp.Reason = ReasonSuppressed
		case result.Verdict == policy.Warn && result.NotifyUser:
			resp.Reason = ReasonWarn
			resp.Message = messageOr(result.Message,
				"This response contains sensitive data. Your organisation permits it and has recorded it.")
		case result.Verdict.Blocks():
			resp.Reason = ReasonFlagged
			resp.Message = messageOr(result.Message,
				"This response contained data your organisation restricts. It has been recorded for review; "+
					"it could not be withheld because it had already rendered.")
		}
		return resp
	}

	resp = s.explained(req, obs, result, s.answer(promptKeyFor(ctx, req.ID), req, dedupeKey, obs, result))
	// A justify prompt refuses for now (Allow false) and gives the grant
	// back; the answer is decided, and settled, again on its own.
	settle(result, resp.Allow)
	return resp
}

// answer turns a decided result into the response for an operation still in
// flight. Handle then adds what the person is told about it (explained).
func (s *Server) answer(key promptKey, req Request, dedupeKey string, obs collector.Observation, result Result) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonAllowed}

	// Redaction, ahead of every other outcome including a hold for
	// justification: a policy that asked to mask sensitive spans wants the
	// masked content sent, not a second question put to the user about
	// content that is no longer what will actually leave. Checked ahead of
	// Suppressed rather than folded into its condition, because the kill
	// switch means "do not act on this tenant's policies today" and rewriting
	// what the user sends is acting on one -- a suppressed tenant gets the
	// unmodified content and an ordinary allow, the same as every other
	// verdict does while suppressed.
	if !result.Suppressed && result.RedactedContent != "" {
		resp.Reason = ReasonRedacted
		resp.RedactedContent = base64.StdEncoding.EncodeToString([]byte(result.RedactedContent))
		resp.Message = messageOr(result.Message,
			"Sensitive data in this was masked before it was allowed through.")
		return resp
	}

	// Same priority tier as redaction and the same reasoning: a policy that
	// asked to disarm an attachment wants the disarmed file sent, not a
	// second question about content that is no longer what will actually
	// leave.
	if !result.Suppressed && len(result.SanitizedContent) > 0 {
		resp.Reason = ReasonSanitized
		resp.SanitizedContent = base64.StdEncoding.EncodeToString(result.SanitizedContent)
		resp.Message = messageOr(result.Message,
			"This file contained macros and was sanitized before it was allowed through.")
		return resp
	}

	// A justify verdict is not finished. The decider has deliberately not
	// recorded it; the operation is refused for now and the user is asked why
	// they need it, and the answer comes back on this same id.
	if !result.Suppressed && result.Verdict.RequiresJustification() {
		if !s.hold(key, obs, result) {
			// Too many unanswered prompts. Allowing is the honest outcome: the
			// alternative is refusing an upload over bookkeeping.
			s.failures.Add(1)
			s.opt.Log.Warn("too many unanswered justification prompts; allowing")
			resp.Reason = ReasonUnavailable
			return resp
		}
		resp.Allow = false
		resp.Reason = ReasonJustify
		resp.Reasons = result.Reasons
		resp.Message = messageOr(result.Message,
			"Your organisation requires a business reason before this leaves the network.")
		return resp
	}

	// An approve verdict cannot hold this connection open the way justify
	// does: the answer comes from a different person on their own schedule,
	// not from a second message on this same id within Budget. So the
	// content's dedupe key was looked up before decide() ran, obs.Approved or
	// obs.ApprovalDenied was set from whatever this server already knew, and
	// what decide() returned already reflects a decision if one existed. This
	// branch's only job left is to answer accordingly, and, if nothing is
	// known yet, ask -- once, asynchronously, never waiting on it.
	if !result.Suppressed && result.Verdict.RequiresApproval() {
		return s.handleApprove(req, dedupeKey, obs, result)
	}

	switch {
	case result.Suppressed:
		// The kill switch is thrown. Reported as suppressed rather than as an
		// ordinary allow so the timeline shows a decision, not an absence.
		resp.Reason = ReasonSuppressed
	case result.Verdict.Blocks() && result.Applied:
		s.denied.Add(1)
		resp.Allow = false
		resp.Reason = ReasonPolicyDeny
		resp.Message = messageOr(result.Message,
			whatIs(req.Kind)+" contains data your organisation does not permit here.")
	case result.Verdict == policy.Warn && result.NotifyUser:
		// Warn is nothing but the message. Delivering it is the entire feature,
		// and until this line existed a warn policy was a log policy with a
		// different word in the console.
		resp.Reason = ReasonWarn
		resp.Message = messageOr(result.Message,
			whatIs(req.Kind)+" contains sensitive data. Your organisation permits it and has recorded it.")
	}
	return resp
}

// resolveJustification records the outcome of a prompt this server raised.
//
// The held observation is what gets recorded, not anything in this message: the
// second message carries a decision, not content, and re-deriving the event
// from what the caller sends now would let it describe a different upload from
// the one that was refused.
func (s *Server) resolveJustification(ctx context.Context, req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonJustified}

	// Keyed by the asking account as well as the id: another user's host
	// cannot answer, or learn anything about, a prompt it did not raise.
	held, ok := s.take(promptKeyFor(ctx, req.ID))
	if !ok {
		// Nothing was asked, or the prompt expired while the user thought about
		// it. Allowing is wrong here -- an unmatched justification would be a
		// way to talk the agent into permitting an upload it never evaluated --
		// so this refuses without recording anything.
		s.opt.Log.Debug("justification for an unknown request", "id", req.ID)
		return Response{ID: req.ID, Allow: false, Reason: ReasonMalformed}
	}

	obs := held.obs
	if req.Declined {
		obs.Declined = true
		resp.Allow = false
		resp.Reason = ReasonDeclined
		s.denied.Add(1)
	} else {
		obs.Justification = clip(req.Justification, MaxJustificationBytes)
	}

	// Recorded now, and exactly once, whichever way the user went. That they
	// were asked and refused is as much a finding as the reason they gave.
	r, err := s.opt.Decider.Evaluate(ctx, obs)
	if err != nil {
		s.failures.Add(1)
		s.opt.Log.Warn("could not record a justification", "err", err)
	}
	settle(r, resp.Allow)
	_ = ctx
	return resp
}

// handleApprove answers an approve-gated request: an already-known decision
// is applied and recorded (decide() has already produced the Result that
// reflects it, via obs.Approved or obs.ApprovalDenied), and anything not yet
// known is refused while, at most once per ApprovalCacheTTL, filed with the
// control plane for a human to decide -- see fileApproval.
func (s *Server) handleApprove(req Request, dedupeKey string, obs collector.Observation, result Result) Response {
	resp := Response{ID: req.ID}

	switch {
	case obs.Approved:
		resp.Allow = true
		resp.Reason = ReasonApproved
		resp.Message = decidedMessage(true, s.approvalNote(dedupeKey))
		return resp
	case obs.ApprovalDenied:
		s.denied.Add(1)
		resp.Allow = false
		resp.Reason = ReasonApprovalDenied
		resp.Message = decidedMessage(false, s.approvalNote(dedupeKey))
		return resp
	}

	// What and where first, then why: the queue shows a shortened message,
	// and the file and its destination are what an approver decides on.
	message := messageOr(result.Message, "An operation on this device needs approval before it can continue.")
	if what := approverContext(obs); what != "" {
		message = what + " \u2014 " + message
	}
	s.fileApproval(ApprovalFiling{
		DedupeKey: dedupeKey,
		Channel:   obs.Channel,
		// The connection's account where it was identified; empty leaves the
		// agent's default, as before.
		ActorUser: obs.Actor.User,
		Message:   message,
	})

	resp.Allow = false
	resp.Reason = ReasonApprovalPending
	resp.Message = messageOr(result.Message,
		"This needs approval from an administrator. Try again in a few minutes.")
	return resp
}

func messageOr(authored, fallback string) string {
	if strings.TrimSpace(authored) != "" {
		return authored
	}
	return fallback
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// decide runs the evaluation under the budget.
//
// The timeout is enforced here rather than trusted to the decision loop: the
// loop reads files and scans content, and the one guarantee this channel owes
// the user is an answer within a few seconds whatever it finds.
func (s *Server) decide(ctx context.Context, obs collector.Observation) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()

	type outcome struct {
		result Result
		err    error
	}
	// Buffered, so that a late evaluation does not leak its goroutine on the
	// send when nobody is left to receive.
	done := make(chan outcome, 1)
	go func() {
		r, err := s.opt.Decider.Evaluate(ctx, obs)
		done <- outcome{r, err}
	}()

	select {
	case o := <-done:
		return o.result, o.err
	case <-ctx.Done():
		// Nobody is left to act on the late answer, and the operation was
		// answered without it: whatever single-use grant it claimed goes
		// back once it arrives.
		go func() { settle((<-done).result, false) }()
		return Result{}, ctx.Err()
	}
}

// observe turns a request into the same shape a collector produces.
func (s *Server) observe(req Request) (collector.Observation, bool) {
	var content []byte
	if req.Content != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.Content)
		if err != nil {
			return collector.Observation{}, false
		}
		if len(decoded) > MaxContentBytes {
			decoded = decoded[:MaxContentBytes]
			req.Truncated = true
		}
		content = decoded
	}

	// Channel and operation both come from the kind. A prompt is its own
	// channel rather than a browser upload with a different operation: "somebody
	// uploaded a file to a website" and "somebody pasted the customer table into
	// ChatGPT" are different questions for a policy author, different rows in a
	// report, and -- since ai_prompt and browser_upload carry different risk
	// weights -- different scores.
	channel, op := collector.ChannelBrowserUpload, collector.OpUpload
	switch req.Kind {
	case KindUpload:
	case KindPaste:
		op = collector.OpPasteOut
	case KindPrompt:
		if !s.aiAssistantOn() {
			// ai_prompt is a paid add-on and it is off for this tenant: the
			// assistant channel is not watched, so this is not an observation.
			// Handle() then allows it like any non-observation -- the base web
			// channel (uploads, pastes) is unaffected.
			return collector.Observation{}, false
		}
		channel, op = collector.ChannelAIPrompt, collector.OpPrompt
	case KindResponse:
		if !s.aiAssistantOn() {
			return collector.Observation{}, false
		}
		channel, op = collector.ChannelAIResponse, collector.OpResponse
	case KindMailAttach, KindMailSend:
		// The email channel only from a webmail page; see mailChannel.
		channel, op = mailChannel(req)
	case KindCodePush:
		return codePushObservation(req, content, s.opt.Now())
	default:
		return collector.Observation{}, false
	}

	// Nothing to inspect and no name to reason about is not an observation.
	if len(content) == 0 && req.FileName == "" {
		return collector.Observation{}, false
	}

	// The destination is where the bytes go, falling back to the tab. An upload
	// widget that posts to a third-party bucket is the case this ordering
	// exists for.
	host := hostOf(req.TargetURL)
	if host == "" {
		host = hostOf(req.PageURL)
	}

	size := req.FileSize
	if size == 0 {
		size = int64(len(content))
	}

	return collector.Observation{
		Channel:    channel,
		Operation:  op,
		OccurredAt: s.opt.Now().UTC(),
		Source:     "browser",
		Actor: collector.Actor{
			// The user is filled in by the agent's default; the extension is in
			// no position to assert one and must not be believed if it tries.
			Process: processOf(req.Browser),
		},
		Object: collector.Object{
			Path: req.FileName,
			Size: size,
		},
		Destination: collector.Destination{
			// "external", not "web". Destination.Kind is a closed vocabulary --
			// removable, external, personal, printer, share, internal -- and it
			// is what the risk model scores on. A value outside it is not an
			// error anywhere; it simply matches nothing, so browser uploads
			// silently scored zero for their destination while every other
			// channel scored fifteen.
			Kind:   "external",
			Domain: host,
			Path:   req.TargetURL,
			// Hints from the page about who is signed in; the decision loop
			// classifies them against the bundle's corporate domains.
			AccountDomain:   accountDomainOf(req.AccountDomain),
			AccountConsumer: req.AccountConsumer,
			Recipients:      recipientsOf(channel, req),
		},
		Inline: content,
	}, true
}

// hostOf extracts a hostname for policy to match on.
//
// Returns empty for anything that is not an absolute http(s) URL. A policy
// matching "*.example.com" must never be satisfied by a string the extension
// made up, and the alternative -- passing through whatever arrived -- would let
// a crafted "javascript:..." or a relative path decide a destination.
func hostOf(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// accountDomainOf keeps an account hint only if it is shaped like a domain.
// The extension is told to send a domain and nothing else; if anything else
// arrives -- a whole address, a name -- it is dropped here rather than
// carried any further, so the agent never holds more than the domain.
func accountDomainOf(raw string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return ""
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return ""
		}
	}
	return d
}

// processOf maps the browser's self-report onto a process name for the
// ApplicationSel condition.
//
// Allowlisted rather than passed through: this string reaches policy
// evaluation, and a caller that could put any value here could satisfy an
// exception scoped to a trusted application.
func processOf(browser string) string {
	switch strings.ToLower(strings.TrimSpace(browser)) {
	case "chrome":
		return "chrome.exe"
	case "edge":
		return "msedge.exe"
	case "firefox":
		return "firefox.exe"
	default:
		return "browser"
	}
}

// aiAssistantOn reports whether the AI-assistant add-on is effective. Nil gate
// means on (unwired test/embedding keeps today's behaviour).
func (s *Server) aiAssistantOn() bool {
	if s.opt.AIAssistantEnabled == nil {
		return true
	}
	return s.opt.AIAssistantEnabled()
}

func (s *Server) assistantHosts() []string {
	if len(s.opt.AssistantHosts) > 0 {
		return s.opt.AssistantHosts
	}
	return DefaultAssistantHosts
}
