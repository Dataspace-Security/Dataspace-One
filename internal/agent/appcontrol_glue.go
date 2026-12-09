package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// appControlState caches the compiled list for the ops document in force.
type appControlState struct {
	mu      sync.Mutex
	issued  time.Time
	matcher *appcontrol.Matcher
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

// appLaunchEvent is the event a matched start records: verdict block when
// it was stopped, log when audit mode let it run.
func (a *Agent) appLaunchEvent(h appcontrol.Hit, pid int32, blocked bool) protocol.Event {
	id, err := uuid.NewV7()
	if err != nil {
		id = uuid.New()
	}
	action := "log"
	if blocked {
		action = "block"
	}
	return protocol.Event{
		Schema: protocol.Schema, EventID: id.String(), DeviceID: a.id.DeviceID,
		OccurredAt: time.Now().UTC(), Channel: "app_launch", Operation: "exec",
		CorrelationID: id.String(), SourceComponent: "app_control", OS: decision.AgentOS(),
		Provenance: protocol.ProvenanceObserved,
		Actor:      protocol.Actor{User: procUser(pid), Process: fmt.Sprintf("pid %d (app-control rule %s by %s)", pid, h.RuleID, h.Match)},
		Object:     protocol.Object{Path: h.Path, Size: h.Size, SHA256: h.SHA256},
		Verdict:    protocol.VerdictSummary{Action: action, Enforced: blocked},
	}
}

func (a *Agent) recordAppLaunch(h appcontrol.Hit, pid int32, blocked bool) {
	if err := a.spool.Append(a.appLaunchEvent(h, pid, blocked)); err != nil {
		a.dropped.Add(1)
	}
}

// appControlLoop runs the exec gate only while the ops document lists
// applications: a device with nothing listed has no hook on every program
// start. Where the platform has no gate it logs once and returns.
func (a *Agent) appControlLoop(ctx context.Context) {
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
		err := appcontrol.Start(gateCtx, appcontrol.Options{
			Current: a.appMatcher, Record: a.recordAppLaunch, OwnPID: int32(os.Getpid()),
		}, a.log)
		stop()
		if errors.Is(err, appcontrol.ErrUnsupported) {
			a.log.Info("app control is not enforced on this device", "reason", err)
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
