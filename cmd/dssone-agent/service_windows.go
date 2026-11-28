//go:build windows

package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/service"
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
func runService(ctx context.Context, log *slog.Logger) (context.Context, func()) {
	inService, err := svc.IsWindowsService()
	if err != nil || !inService {
		return ctx, func() {}
	}

	ctx, cancel := context.WithCancel(ctx)
	handler := &serviceHandler{stop: cancel, log: log}

	go func() {
		if err := svc.Run(ServiceName, handler); err != nil {
			log.Error("service control dispatcher failed", "err", err)
			cancel()
		}
	}()

	return ctx, cancel
}

type serviceHandler struct {
	stop func()
	log  *slog.Logger
}

func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	s <- svc.Status{State: svc.StartPending}
	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for change := range r {
		switch change.Cmd {
		case svc.Interrogate:
			s <- change.CurrentStatus

		case svc.Stop, svc.Shutdown:
			h.log.Info("service stop requested")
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
