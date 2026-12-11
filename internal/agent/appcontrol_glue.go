package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// appControlState caches the compiled list for the ops document in force,
// and the parts of app control that live as long as the agent.
type appControlState struct {
	mu      sync.Mutex
	issued  time.Time
	matcher *appcontrol.Matcher
	// gate is true while the Linux exec gate is installed; the launch
	// monitor then leaves stopping programs to it.
	gate atomic.Bool
	// gateUnsupported: the exec gate cannot run here (not Linux, or no
	// fanotify permission events), so the monitor terminates after launch.
	gateUnsupported atomic.Bool
	once            sync.Once
	mon             *appcontrol.Monitor
	ident           *appcontrol.IdentityCache
	native          *appcontrol.NativeManager
	nativeStatus    atomic.Pointer[protocol.NativePolicyStatus]
}

func (a *Agent) appMatcher() *appcontrol.Matcher {
	if a.ops == nil {
		return nil
	}
	settings, issued := a.ops.AppControl()
	a.appCtl.mu.Lock()
	defer a.appCtl.mu.Unlock()
	if !issued.Equal(a.appCtl.issued) || (settings == nil) != (a.appCtl.matcher == nil) {
		a.appCtl.issued = issued
		a.appCtl.matcher = appcontrol.Compile(settings)
	}
	return a.appCtl.matcher
}

// appParts builds the long-lived pieces on first use.
func (a *Agent) appParts() {
	a.appCtl.once.Do(func() {
		a.appCtl.ident = appcontrol.NewIdentityCache()
		a.appCtl.native = &appcontrol.NativeManager{Dir: a.cfg.DataDir, Log: a.log}
		a.appCtl.mon = appcontrol.NewMonitor(appcontrol.MonitorOptions{
			List: appcontrol.ListProcesses,
			// The monitor stops programs only where the exec gate is not
			// installed; with the gate in place the gate decides and
			// records, and the monitor only observes.
			Current: func() *appcontrol.Matcher {
				if a.appCtl.gate.Load() {
					return nil
				}
				return a.appMatcher()
			},
			Terminate:  true,
			Kill:       appcontrol.KillProcess,
			Identify:   a.appIdentify,
			Authorized: a.appAuthorized,
			Record:     a.recordAppLaunch,
			Learning: func() bool {
				s, _ := a.ops.AppControl()
				return s != nil && s.Mode == protocol.AppControlLearning
			},
			Removable: appcontrol.Removable,
			OwnPID:    int32(os.Getpid()),
		})
	})
}

func (a *Agent) appIdentify(exe string) appcontrol.Identity {
	if a.appCtl.ident == nil {
		return appcontrol.Identity{}
	}
	return a.appCtl.ident.Identify(exe)
}

// appAuthorized reports a temporary authorization of a blocked program: an
// exception grant on the app_launch channel for the rule that stopped it, or
// for the executable itself (protocol.AppAuthorizationID of its SHA-256).
// It lapses on this device's clock like every other grant.
func (a *Agent) appAuthorized(ruleID, sha string) bool {
	if a.exceptions == nil {
		return false
	}
	byHash := ""
	if sha != "" {
		byHash = protocol.AppAuthorizationID(sha)
	}
	for _, g := range a.exceptions.Grants(time.Now()) {
		if len(g.Channels) > 0 && !slices.Contains(g.Channels, protocol.AppAuthorizationChannel) {
			continue
		}
		if (ruleID != "" && g.PolicyID == ruleID) || (byHash != "" && g.PolicyID == byHash) {
			return true
		}
	}
	return false
}

// appLaunchEvent is the event a hit records: verdict block when it was
// stopped, log when it ran (audit, learning, or a temporary authorization).
func (a *Agent) appLaunchEvent(h appcontrol.Hit, pid int32, blocked bool) protocol.Event {
	id, err := uuid.NewV7()
	if err != nil {
		id = uuid.New()
	}
	action := "log"
	if blocked {
		action = "block"
	}
	how := ""
	switch {
	case h.Authorized:
		how = ", allowed by a temporary authorization"
	case blocked && !a.appCtl.gate.Load():
		how = ", terminated after launch"
	}
	rule := h.RuleID
	if h.Match == appcontrol.MatchNotAllowed {
		rule = "allow list"
	}
	signer := ""
	if id := h.Identity; id.Publisher != "" || id.TeamID != "" || id.Package != "" {
		signer = fmt.Sprintf(", publisher %q team %q package %q", id.Publisher, id.TeamID, id.Package)
	}
	return protocol.Event{
		Schema: protocol.Schema, EventID: id.String(), DeviceID: a.id.DeviceID,
		OccurredAt: time.Now().UTC(), Channel: "app_launch", Operation: "exec",
		CorrelationID: id.String(), SourceComponent: "app_control", OS: decision.AgentOS(),
		Provenance: protocol.ProvenanceObserved,
		Actor: protocol.Actor{User: procUser(pid),
			Process: fmt.Sprintf("pid %d (app-control rule %s by %s%s%s)", pid, rule, h.Match, signer, how)},
		Object:  protocol.Object{Path: h.Path, Size: h.Size, SHA256: h.SHA256},
		Verdict: protocol.VerdictSummary{Action: action, Enforced: blocked},
	}
}

func (a *Agent) recordAppLaunch(h appcontrol.Hit, pid int32, blocked bool) {
	if err := a.spool.Append(a.appLaunchEvent(h, pid, blocked)); err != nil {
		a.dropped.Add(1)
	}
}

// appControlLoop runs the exec gate only while the ops document lists
// applications to stop: a device with nothing to stop has no hook on every
// program start. Where the platform has no gate it says so once and leaves
// stopping to the launch monitor (terminate after launch).
func (a *Agent) appControlLoop(ctx context.Context) {
	a.appParts()
	go a.launchMonitorLoop(ctx)
	const check = 30 * time.Second
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(check):
			return true
		}
	}
	for ctx.Err() == nil {
		if a.appMatcher() == nil {
			if !wait() {
				return
			}
			continue
		}
		gateCtx, stop := context.WithCancel(ctx)
		go func() {
			// Lift the gate once the list is gone (capability off, rules removed).
			for gateCtx.Err() == nil {
				select {
				case <-gateCtx.Done():
					return
				case <-time.After(check):
				}
				if a.appMatcher() == nil {
					stop()
				}
			}
		}()
		a.appCtl.gate.Store(true)
		err := appcontrol.Start(gateCtx, appcontrol.Options{
			Current: a.appMatcher, Record: a.recordAppLaunch, OwnPID: int32(os.Getpid()),
			Identify: a.appIdentify, Authorized: a.appAuthorized,
		}, a.log)
		a.appCtl.gate.Store(false)
		stop()
		if errors.Is(err, appcontrol.ErrUnsupported) {
			a.appCtl.gateUnsupported.Store(true)
			a.log.Info("app control has no exec gate on this device; disallowed programs are terminated after launch", "reason", err)
			return
		}
		if err != nil {
			a.log.Warn("app control exec gate stopped; restarting", "err", err)
			if !wait() {
				return
			}
		}
	}
}

// launchMonitorLoop samples new processes while app control is on: every
// second while it may have to terminate a program (no gate, a list in
// force), every ten seconds otherwise. On macOS, eslogger (when the agent
// may run it) reports each exec as it happens and the sampling is a
// backstop.
func (a *Agent) launchMonitorLoop(ctx context.Context) {
	if runtime.GOOS == "darwin" {
		go func() {
			for ctx.Err() == nil {
				s, _ := a.ops.AppControl()
				if s != nil && appcontrol.StreamExecs(ctx, a.appCtl.mon.Exec) {
					continue // eslogger ended after working: start it again
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Minute):
				}
			}
		}()
	}
	lastNative := time.Time{}
	for ctx.Err() == nil {
		s, _ := a.ops.AppControl()
		every := 10 * time.Second
		if s != nil {
			if !a.appCtl.gate.Load() && a.appMatcher() != nil {
				every = time.Second
			}
			if err := a.appCtl.mon.Tick(); err != nil {
				every = time.Minute
			}
		}
		if time.Since(lastNative) > 30*time.Second {
			lastNative = time.Now()
			if st := a.appCtl.native.Sync(ctx, s); st != nil {
				a.appCtl.nativeStatus.Store(st)
			} else {
				a.appCtl.nativeStatus.Store(nil)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// appEnforcement states how app control acts here, for the console.
func (a *Agent) appEnforcement() *protocol.AppEnforcementStatus {
	s, _ := a.ops.AppControl()
	if s == nil {
		return nil
	}
	st := &protocol.AppEnforcementStatus{Method: protocol.EnforceNone, Native: a.appCtl.nativeStatus.Load()}
	switch {
	case a.appCtl.gate.Load():
		st.Method = protocol.EnforceExecGate
		st.Detail = "Linux fanotify: listed programs are stopped before they run."
	case a.appMatcher() != nil:
		st.Method = protocol.EnforceTerminate
		st.Detail = "No pre-execution hook on this device: a disallowed program starts and is terminated within about a second."
	default:
		st.Detail = "Nothing to stop: learning, or no rules."
	}
	if s.Mode != protocol.AppControlEnforce {
		st.Detail += " Mode " + s.Mode + ": nothing is stopped."
	}
	return st
}

// hostReportLoop sends the host report the ops document asks for.
func (a *Agent) hostReportLoop(ctx context.Context) {
	a.appParts()
	for {
		every := time.Duration(protocol.HostReportDefaultMinutes) * time.Minute
		hr := a.ops.HostReport()
		if hr != nil {
			if hr.IntervalMinutes > 0 {
				every = time.Duration(hr.IntervalMinutes) * time.Minute
			}
			a.sendHostReport(ctx, hr)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (a *Agent) sendHostReport(ctx context.Context, hr *protocol.HostReportSettings) {
	rep := buildHostReport(hr, a.appCtl.mon, appcontrol.ReadAdmins, appcontrol.ReadNetwork)
	rep.Enforcement = a.appEnforcement()
	if err := a.api().PostHostReport(ctx, rep); err != nil {
		a.appCtl.mon.Restore(rep.Launches)
		a.log.Debug("host report not sent", "err", err)
	}
}

// buildHostReport collects what hr asks for.
func buildHostReport(hr *protocol.HostReportSettings, mon *appcontrol.Monitor,
	admins func() ([]protocol.LocalAdmin, bool),
	network func() ([]protocol.Listener, []protocol.Connection, bool)) protocol.HostReport {
	var rep protocol.HostReport
	if hr.Admins {
		rep.Admins, rep.AdminsKnown = admins()
	}
	if hr.Launches && mon != nil {
		rep.Launches = mon.Drain()
	}
	if hr.Network {
		rep.Listeners, rep.Connections, rep.NetworkKnown = network()
	}
	return rep
}

// procUser names the user a process runs as, from /proc (Linux); empty
// where that is not available.
func procUser(pid int32) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				return ""
			}
			if u, err := user.LookupId(f[0]); err == nil {
				return u.Username
			}
			return "uid " + f[0]
		}
	}
	return ""
}
