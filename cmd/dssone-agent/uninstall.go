package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// releaseProtection is the running agent's answer to service.ReleaseControl,
// set by runAgent once the agent exists. Nil until then, and in every process
// that is not the service.
var releaseProtection func() error

// reportTimeout bounds the wait for the control plane to take a report. An
// uninstall must not hang on a machine with no network; the report is queued
// for the agent to send instead, where there still is an agent.
const reportTimeout = 10 * time.Second

// authorizeUninstall decides whether an uninstall may proceed, before anything
// is touched, and reports the decision to the control plane.
//
// The escape hatches, which docs/TAMPER_PROTECTION.md also lists:
//
//   - a device that never enrolled, or whose signed settings never turned
//     protection on, needs no code;
//   - a retired device still accepts its code, and the console shows it for
//     retired devices for exactly this reason;
//   - an MSI upgrade (-upgrade) needs no code, because it does not remove the
//     agent: a protected service is left registered for the new version to
//     adopt. keep reports that case.
//
// With a valid code the service's hardening is lifted first (on Windows, by
// asking the running agent, which checks the code itself), and the uninstall
// is reported as authorised. Without one it is refused, reported, and nothing
// changes.
func authorizeUninstall(dataDir, code string, upgrade, userMode bool, log *slog.Logger) (keep bool, err error) {
	u, err := tamper.CheckUninstall(dataDir, code)
	if upgrade {
		// Settings that no longer verify are treated as protected: keeping
		// the service registered is the safe side of not knowing.
		return u.Protected || errors.Is(err, tamper.ErrUnverifiable), nil
	}
	if errors.Is(err, tamper.ErrUnverifiable) && code != "" && !userMode {
		// The settings on disk were damaged or edited, so the code cannot be
		// checked here. The running agent holds them in memory and can --
		// and only its answer counts: RequestRelease would lift the
		// hardening itself for SYSTEM (and has nothing to lift elsewhere),
		// which with nothing checked would let any code through.
		if rerr := service.ReleaseByAgent(dataDir, code); rerr == nil {
			report(u, dataDir, protocol.TamperUninstallAuthorized, "code checked by the running agent", log)
			return false, nil
		}
	}
	if err != nil {
		if u.Enrolled {
			report(u, dataDir, protocol.TamperUninstallRefused, refusalDetail(err), log)
		}
		return false, fmt.Errorf("uninstall refused: %w. Find the code on this device's page in the console "+
			"(Devices, then the device, then Show uninstall code) and run: dssone-agent uninstall -code <code>", err)
	}
	if !u.Protected {
		return false, nil
	}
	if !userMode {
		if err := service.RequestRelease(dataDir, code); err != nil {
			return false, fmt.Errorf("uninstall: the code is right but the service protection could not be lifted: %w", err)
		}
	}
	report(u, dataDir, protocol.TamperUninstallAuthorized, "", log)
	return false, nil
}

func refusalDetail(err error) string {
	switch {
	case errors.Is(err, tamper.ErrCodeRequired):
		return "no uninstall code was given"
	case errors.Is(err, tamper.ErrBadCode):
		return "a wrong uninstall code was given"
	case errors.Is(err, tamper.ErrUnverifiable):
		return "the agent's signed settings on disk are missing, out of date or do not verify"
	}
	return err.Error()
}

// report files a tamper report directly, or queues it for the running agent
// when the control plane cannot be reached. Never fails the uninstall: the
// decision has been made, and a report is a record of it, not a condition.
//
// An authorised uninstall first writes the uninstall tombstone and reports
// that: the control plane records it on the device, so the console can tell
// a machine whose agent was removed with its code from one that went silent.
// Undelivered, the tombstone itself waits in the data directory for an agent
// still running from it (see tamper.Tombstone); the queue is the fallback
// only when the tombstone could not be written.
func report(u tamper.Uninstall, dataDir, kind, detail string, log *slog.Logger) {
	r := protocol.TamperReport{Kind: kind, Detail: detail, OccurredAt: time.Now().UTC(), Generation: u.Generation}
	if kind == protocol.TamperUninstallAuthorized {
		ts := tamper.Tombstone{UninstalledAt: r.OccurredAt, Generation: u.Generation, Detail: detail}
		err := tamper.WriteTombstone(dataDir, ts)
		if err == nil {
			if _, err := tamper.DeliverTombstone(dataDir, func(r protocol.TamperReport) error {
				return sendReport(u, r)
			}); err != nil {
				log.Info("uninstall tombstone kept for the agent to report", "err", err)
			}
			return
		}
		log.Warn("could not write the uninstall tombstone", "err", err)
	}
	if sendReport(u, r) == nil {
		return
	}
	if err := tamper.QueueReport(dataDir, r); err != nil {
		log.Warn("could not record the uninstall attempt for the console", "err", err)
	}
}

// sendReport files r with the control plane directly, with the identity and
// proxy in u.
func sendReport(u tamper.Uninstall, r protocol.TamperReport) error {
	if u.Config.ServerURL == "" {
		return errors.New("no control plane configured")
	}
	if err := client.SetProxy(proxyOr(u.Config.Proxy)); err != nil {
		return err
	}
	api, err := client.New(u.Config.ServerURL, u.Identity, u.Config.InsecureSkipVerify)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	return api.ReportTamper(ctx, r)
}
