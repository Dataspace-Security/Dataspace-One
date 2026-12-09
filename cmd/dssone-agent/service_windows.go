//go:build windows

package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/protocol"
	"golang.org/x/sys/windows/svc"
)

// ServiceName is what the agent registers as with the service control manager.
const ServiceName = "DataspaceDLPAgent"

// runningAsService reports whether the service control manager started this
// process.
func runningAsService() bool {
	in, err := svc.IsWindowsService()
	return err == nil && in
}

// runService integrates with the Windows service control manager.
//
// When started by the SCM, a service must report SERVICE_RUNNING promptly or
// Windows kills it as failed to start, and it must handle SERVICE_CONTROL_STOP
// or the SCM force-terminates it on shutdown -- which shows up in the health
// counters as a crash and makes a staged rollout look like it is failing.
//
// Run interactively (from a console) this detects that and does nothing, so the
// same binary works both ways.
//
// It also forwards the SCM's power notices, so the agent can tell the control
// plane before the machine sleeps or shuts down (agent/presence.go).
func runService(ctx context.Context, log *slog.Logger) (context.Context, func(), <-chan agent.PowerEvent) {
	inService, err := svc.IsWindowsService()
	if err != nil || !inService {
		return ctx, func() {}, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	power := make(chan agent.PowerEvent, 4)
	handler := &serviceHandler{stop: cancel, log: log, power: power}

	go func() {
		if err := svc.Run(ServiceName, handler); err != nil {
			log.Error("service control dispatcher failed", "err", err)
			cancel()
		}
	}()

	return ctx, cancel, power
}

type serviceHandler struct {
	stop  func()
	log   *slog.Logger
	power chan agent.PowerEvent
}

// Power broadcast event types (winuser.h) delivered with SERVICE_CONTROL_POWEREVENT.
const (
	pbtAPMSuspend         = 0x4
	pbtAPMResumeSuspend   = 0x7
	pbtAPMResumeAutomatic = 0x12
)

// announce hands the agent a power notice and waits, briefly, for its goodbye
// to go out. Windows gives a suspend notice about two seconds; the wait is
// bounded below that so the machine is never held up by an unreachable server.
func (h *serviceHandler) announce(reason string, wait time.Duration) {
	ev := agent.PowerEvent{Reason: reason, Done: make(chan struct{})}
	select {
	case h.power <- ev:
	default:
		return
	}
	if wait <= 0 {
		return
	}
	select {
	case <-ev.Done:
	case <-time.After(wait):
	}
}

func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent

	s <- svc.Status{State: svc.StartPending}
	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for change := range r {
		switch change.Cmd {
		case svc.Interrogate:
			s <- change.CurrentStatus

		case svc.PowerEvent:
			switch change.EventType {
			case pbtAPMSuspend:
				h.announce(protocol.DepartSleep, 1500*time.Millisecond)
			case pbtAPMResumeSuspend, pbtAPMResumeAutomatic:
				h.announce(agent.PowerResume, 0)
			}
			s <- change.CurrentStatus

		case svc.Stop, svc.Shutdown:
			h.log.Info("service stop requested")
			if change.Cmd == svc.Shutdown {
				// Before the stop: the stop itself would otherwise be
				// reported as the agent being stopped on a running machine.
				h.announce(protocol.DepartShutdown, 2*time.Second)
			}
			// Announce the stop before doing it, with a hint generous enough to
			// cover draining in-flight work. Without the hint the SCM's default
			// patience is short and a busy agent gets killed mid-drain.
			s <- svc.Status{State: svc.StopPending, WaitHint: 20000}
			h.stop()

			// Give the agent a moment to unwind before the process exits.
			time.Sleep(2 * time.Second)
			return false, 0

		case svc.Cmd(service.ReleaseControl):
			// An administrator's uninstall asking for the hardening to be
			// lifted. The agent checks the code it left; see uninstall.go.
			if releaseProtection != nil {
				if err := releaseProtection(); err != nil {
					h.log.Warn("release of service protection refused", "err", err)
				}
			}
			s <- change.CurrentStatus

		default:
			h.log.Debug("unexpected service control request", "cmd", change.Cmd)
		}
	}
	return false, 0
}

// supervised reports whether the service control manager runs the agent,
// whose recovery actions (service.Install sets them) restart it after the
// exit that follows a self-update.
func supervised() bool {
	in, err := svc.IsWindowsService()
	return err == nil && in
}
