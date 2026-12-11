package agent

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// settleTimeoutTruth reconciles a recorded event with the answer the channel
// actually gave when its decision budget ran out.
//
// The channel answers the kernel (or the user's click) within its budget and
// does not wait for a slow content inspection: on a fail-open timeout it
// answers allow, so the data goes through even under a block policy. The
// decider that is still evaluating that same operation finishes after the
// answer and would otherwise spool "policy blocked it" -- the opposite of
// what happened. When the budget has already expired, stamp the record to
// match the answer that actually went out.
//
// ctx is the channel's budgeted decision context; it is a plain (never
// deadline-carrying) context on the paths that have no budget, in which case
// nothing was ever answered on a timeout and the record stands as computed.
func (a *Agent) settleTimeoutTruth(ctx context.Context, obs collector.Observation, result *decision.Result) {
	if ctx == nil || ctx.Err() != context.DeadlineExceeded {
		return
	}
	// A fail-closed policy answers a budget expiry with a deny: the operation
	// was actually stopped, so the record (Enforced already true) is the
	// truth and is left alone. Only a fail-open expiry let the data through,
	// and that is the record to correct.
	if a.loop.FailClosedFor(obs) {
		return
	}
	result.Event.Verdict.Enforced = false
	result.Event.Verdict.AnsweredByTimeout = true
}

// shimDecider answers the kernel shim from the same decision loop the
// collectors use.
//
// One evaluator, not two. If enforcement had its own path, monitor mode would
// stop predicting what enforcement will do -- and monitor mode predicting
// enforcement is the entire premise of ADR-0002 and of the policy simulator a
// customer uses before turning blocking on.
type shimDecider struct{ a *Agent }

func (d shimDecider) Evaluate(ctx context.Context, obs collector.Observation) (verdict.Result, error) {
	result, err := d.a.decideAndRecord(ctx, obs, "enforced")
	if err != nil {
		return verdict.Result{}, err
	}
	return verdict.Result{
		Verdict: result.Verdict,
		Applied: result.Applied,
		// The loop already forces Applied to false while the switch is thrown.
		// This carries *why*, so an incident timeline can tell a deliberate
		// stand-down from an agent that could not decide.
		Suppressed: d.a.suppressed.Load(),
	}, nil
}

// decideAndRecord evaluates one observation and spools the result.
//
// Shared by every synchronous caller that has someone waiting on the answer --
// the kernel shim and the browser channel. One implementation rather than one
// per caller, because the part that is easy to leave out is the recording: a
// block that produced no record is a user who was stopped, an admin who cannot
// say why, and an incident nobody can review, which is most of what a DLP
// deployment is bought for.
//
// ctx is the channel's budgeted decision context. The caller still records
// after the budget has expired (that is how a slow inspection is observed
// without a leak), so the record is reconciled with the answer that actually
// went out before it is spooled: see settleTimeoutTruth.
//
// Spooling failure is logged and swallowed. Failing to record a block is bad;
// failing to answer the thing that is holding a user's click is worse.
func (a *Agent) decideAndRecord(ctx context.Context, obs collector.Observation, what string) (decision.Result, error) {
	started := time.Now()
	result, err := a.loop.Evaluate(obs)
	a.decideTimes.add(time.Since(started))
	if err != nil {
		return decision.Result{}, err
	}
	// The shim applies this verdict as it is: a single-use grant that waived
	// it is spent exactly when the operation is let through.
	a.loop.Settle(result, !result.Applied)
	a.settleTimeoutTruth(ctx, obs, &result)
	a.record(result, what)
	return result, nil
}

// record counts a decision and spools its event.
//
// Separate from evaluating it, because the browser channel has one case where
// the two are not simultaneous: a justify verdict is decided now and recorded
// only once the user has answered.
func (a *Agent) record(result decision.Result, what string) {
	a.verdicts.Add(1)
	if result.Inspected {
		a.inspects.Add(1)
	}
	a.noteActivity(result,
		a.shouldQuarantine(result) || a.shouldEncrypt(result) || worthReporting(result), what)
	if a.shouldQuarantine(result) {
		a.goAction(func() { a.quarantineAndRecord(result, what) })
		return
	}
	if a.shouldEncrypt(result) {
		a.goAction(func() { a.encryptAndRecord(result, what) })
		return
	}
	if worthReporting(result) {
		if err := a.spool.Append(result.Event); err != nil {
			a.dropped.Add(1)
			a.log.Warn("could not spool an event", "kind", what, "err", err)
		}
	}
}

// browserDecider is the same decision path, answering the web channel.
type browserDecider struct{ a *Agent }

// Evaluate decides, and records unless the outcome is still pending.
//
// A justify verdict that nobody has answered yet is not recorded here: the
// browser server holds it, asks the user, and comes back with their answer
// on the same connection, at which point this runs again and spools one
// event carrying it. An approve verdict nobody has decided yet is the same
// omission for a different reason -- there is no second message on this
// connection ever coming, only a later, separate attempt of the same
// content that the browser server's own cache has resolved by the time it
// reaches here, if it has been resolved at all. Either way: one operation,
// one event, whichever way it was decided, and none while it still is not.
func (d browserDecider) Evaluate(ctx context.Context, obs collector.Observation) (browser.Result, error) {
	started := time.Now()
	result, err := d.a.loop.Evaluate(obs)
	d.a.decideTimes.add(time.Since(started))
	if err != nil {
		return browser.Result{}, err
	}

	justifyAnswered := obs.Justification != "" || obs.Declined
	approveAnswered := obs.Approved || obs.ApprovalDenied
	pending := (result.Verdict.RequiresJustification() && !justifyAnswered) ||
		(result.Verdict.RequiresApproval() && !approveAnswered)
	wrapped := d.wrap(result)
	// The browser server knows whether the operation went ahead -- an
	// allowed answer it sent back in time -- and settles the single-use
	// grants this decision holds then (browser.Result.Settle).
	wrapped.Settle = d.a.loop.Settler(result)
	// When the extension's budget expired, the operation was let through and
	// the record must say so: a block recorded for a click that actually
	// happened is the same lie as the kernel path's.
	d.a.settleTimeoutTruth(ctx, obs, &result)
	if !pending {
		d.a.record(result, "browser")
		// Only a recorded event can be reported as a false positive.
		wrapped.EventID = result.Event.EventID
	}
	return wrapped, nil
}

func (d browserDecider) wrap(result decision.Result) browser.Result {
	return browser.Result{
		Verdict:          result.Verdict,
		Applied:          result.Applied,
		Suppressed:       d.a.suppressed.Load(),
		Message:          result.Message,
		NotifyUser:       result.NotifyUser,
		Reasons:          result.Reasons,
		RedactedContent:  result.RedactedContent,
		SanitizedContent: result.SanitizedContent,
		PolicyID:         result.Explain.PolicyID,
		PolicyName:       result.Explain.PolicyName,
		DataTypes:        result.Explain.DataTypes,
		Instead:          result.Explain.Instead,
		ApprovedAITool:   result.Explain.ApprovedAITool,
		Translations:     result.Explain.Translations,
		PolicyLink:       result.Explain.PolicyLink,
		Coaching:         result.Explain.Coaching,
		NoticeURL:        result.Explain.NoticeURL,
		ProductName:      result.Explain.ProductName,
		BrandColor:       result.Explain.BrandColor,
	}
}

// shimLoop serves the verdict channel until ctx ends.
//
// Every failure here leaves the agent monitoring. That is deliberate, and the
// squatting case is why: if a local user creates our pipe name first, Listen
// fails, and an agent that responded by exiting would hand any unprivileged
// user a way to switch the whole thing off. Instead enforcement is unavailable,
// monitoring continues, and the control plane is told on the next heartbeat --
// a device reporting an unhealthy shim is visible in the console and halts a
// staged rollout.
//
// In enforce mode the Windows minifilter's port runs beside the channel below
// (filterPortLoop); on every other platform that returns at once.
func (a *Agent) shimLoop(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	if a.cfg.Mode == config.ModeEnforce {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.filterPortLoop(ctx)
		}()
	}

	ln, err := listenVerdicts()
	if err != nil {
		if errors.Is(err, verdict.ErrNoShim) {
			a.localEnforcerLoop(ctx)
			return
		}
		a.log.Error("could not open the verdict channel; enforcement is unavailable",
			"err", err, "pipe", verdict.PipeName)
		return
	}
	defer ln.Close()

	a.log.Info("verdict channel open", "pipe", verdict.PipeName)
	if err := a.shim.Serve(ctx, ln); err != nil && ctx.Err() == nil {
		a.log.Error("verdict channel stopped", "err", err)
	}
}

// Seams for tests; production values are the real platform functions.
var (
	listenVerdicts     = verdict.Listen
	startLocalEnforcer = verdict.StartLocalEnforcer
	runFilterPort      = verdict.RunFilterPort
)

// filterPortLoop keeps the agent connected to the Windows minifilter.
//
// Enforce mode only, and that is the whole of how the driver's lifetime is
// tied to the mode: the agent is what loads it (FilterLoad, a demand-start
// service), so a monitor-mode machine never has the driver in its kernel at
// all. While connected the shim counts as attached, so the heartbeat's
// shim_healthy -- and from it the console's "can block" and the rollout gate
// -- is true exactly while a driver is live and answering through us. A
// driver that is not installed, not signed, or refuses to load leaves it
// false and the agent monitoring, which is the state every Windows endpoint
// is in until the driver ships.
//
// On platforms without a filter port RunFilterPort returns ErrNoShim at once.
// A panic in here is contained: losing the driver connection must never take
// the agent down with it.
func (a *Agent) filterPortLoop(ctx context.Context) {
	defer func() {
		if v := recover(); v != nil {
			a.log.Error("enforcement driver loop panicked; monitoring continues", "panic", v)
		}
	}()
	err := runFilterPort(ctx, a.shim, verdict.FilterPortOptions{Log: a.log})
	if err != nil && !errors.Is(err, verdict.ErrNoShim) {
		a.log.Warn("enforcement driver loop stopped; monitoring continues", "err", err)
	}
}

// localEnforcerLoop runs when the platform has no shim channel to listen on.
//
// In monitor mode nothing is started: there is nothing to enforce and no
// reason to ask the kernel for permission events. In enforce mode on Linux it
// runs the fanotify enforcer, which answers through the same verdict.Server.
// Every outcome leaves the agent running: an enforcer that cannot start (no
// CAP_SYS_ADMIN, old kernel) is logged once and monitoring continues, and the
// heartbeat's ShimHealthy stays false so the console and the rollout gate see
// it. This never returns an error and never stops the agent.
func (a *Agent) localEnforcerLoop(ctx context.Context) {
	if a.cfg.Mode != config.ModeEnforce {
		a.log.Info("monitor mode: nothing is blocked on this device until it is switched to enforce")
		return
	}

	err := startLocalEnforcer(ctx, a.shim, a.log, verdict.LocalOptions{})
	switch {
	case err == nil:
		a.log.Info("local enforcer stopped")
	case errors.Is(err, verdict.ErrNoShim):
		a.log.Info("no enforcement shim on this platform; monitoring only")
	case errors.Is(err, verdict.ErrEnforcerUnavailable):
		a.log.Warn("enforcement unavailable: needs CAP_SYS_ADMIN and a kernel with fanotify "+
			"permission events; monitoring continues", "err", err)
	default:
		a.log.Warn("local enforcer stopped with an error; monitoring continues", "err", err)
	}
}

// ServeVerdicts answers the enforcement shim over ln until ctx ends.
//
// Exported because the transport is platform-specific and Run should not be the
// only thing that can supply one. Run opens the Windows named pipe; a test
// driver, or a future platform's channel, hands in its own listener here and
// gets the identical decision path.
func (a *Agent) ServeVerdicts(ctx context.Context, ln net.Listener) error {
	return a.shim.Serve(ctx, ln)
}

// VerdictStats are the shim counters, for tests and for `dssone-agent status`.
func (a *Agent) VerdictStats() verdict.Stats { return a.shim.Stats() }

// browserLoop serves the web channel until ctx ends.
//
// Fails the same way shimLoop does, for the same reason: if the endpoint cannot
// be opened -- squatted, permissions wrong, data directory unwritable -- the
// browser channel is unavailable, monitoring continues on every other channel,
// and the control plane hears about it on the next heartbeat. An agent that
// exited over this would let any unprivileged user disable DLP by taking a
// socket name.
//
// Every failure here is logged at Error, with no "this platform has no channel"
// case, because every platform the agent builds for has one.
func (a *Agent) browserLoop(ctx context.Context) {
	ln, err := browser.Listen(a.cfg.DataDir)
	if err != nil {
		a.log.Error("could not open the browser channel; web uploads are not inspected",
			"err", err)
		return
	}
	defer ln.Close()

	a.log.Info("browser channel open", "endpoint", ln.Addr().String())
	if err := a.browser.Serve(ctx, ln); err != nil && ctx.Err() == nil {
		a.log.Error("browser channel stopped", "err", err)
	}
}

// ServeBrowser answers the browser host over ln until ctx ends.
//
// Exported for the same reason ServeVerdicts is: the transport is
// platform-specific, and a test -- or a future platform -- supplies its own
// listener and gets the identical decision path rather than a parallel one.
func (a *Agent) ServeBrowser(ctx context.Context, ln net.Listener) error {
	return a.browser.Serve(ctx, ln)
}

// BrowserStats are the web-channel counters, for the heartbeat and for
// `dssone-agent status`.
func (a *Agent) BrowserStats() browser.Stats { return a.browser.Stats() }
