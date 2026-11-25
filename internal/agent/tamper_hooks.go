package agent

import (
	"context"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Tamper protection inside the running agent. The rules live in
// internal/agent/tamper; this file is where the heartbeat loop meets them.

// beforeBeat runs the integrity check and sends any tamper reports the
// uninstall command queued, so both reach the console with this heartbeat.
func (a *Agent) beforeBeat(ctx context.Context) {
	a.guard.Check()

	queued, err := tamper.PendingReports(a.cfg.DataDir)
	if err != nil {
		a.log.Warn("queued tamper reports were unreadable and dropped", "err", err)
		return
	}
	sent := 0
	for _, r := range queued {
		if err := a.api().ReportTamper(ctx, r); err != nil {
			a.log.Debug("tamper report not delivered yet", "err", err)
			break
		}
		sent++
	}
	if sent > 0 {
		if err := tamper.DropReports(a.cfg.DataDir, sent); err != nil {
			a.log.Warn("could not clear delivered tamper reports", "err", err)
		}
	}
	// An uninstall tombstone the uninstall could not deliver: this agent is
	// still running from the data directory it was written in.
	if _, err := tamper.DeliverTombstone(a.cfg.DataDir, func(r protocol.TamperReport) error {
		return a.api().ReportTamper(ctx, r)
	}); err != nil {
		a.log.Debug("uninstall tombstone not delivered yet", "err", err)
	}
}

// tamperHealth adds the settings state and tamper flags to a heartbeat.
func (a *Agent) tamperHealth(hb *protocol.Heartbeat) {
	st := a.guard.State()
	hb.Settings = &st
	a.tamperEvents.Store(a.guard.Health(&hb.Health))
}

// afterBeat applies a newer signed settings document from the response and
// clears what the heartbeat has reported.
func (a *Agent) afterBeat(resp client.HeartbeatResponse) {
	a.guard.Acknowledge(a.tamperEvents.Load())
	if resp.Settings == nil {
		return
	}
	if err := a.guard.Apply(*resp.Settings); err != nil {
		// A document that does not verify came from something answering for
		// the control plane that does not hold the tenant key. Logged loudly;
		// the agent keeps what it holds.
		a.log.Error("refused agent settings from the control plane", "err", err)
	}
}

// ReleaseProtection answers service.ReleaseControl: an administrator's
// uninstall has left a code in the data directory, and the agent -- the one
// holding the verified settings in memory, whatever has happened to the files
// -- decides whether it is the right one before lifting its own hardening.
func (a *Agent) ReleaseProtection() error {
	code, err := service.TakeReleaseRequest(a.cfg.DataDir)
	if err != nil {
		return err
	}
	if err := a.guard.Release(code); err != nil {
		gen := 0
		if s := a.guard.Settings(); s != nil && s.Uninstall != nil {
			gen = s.Uninstall.Generation
		}
		r := protocol.TamperReport{Kind: protocol.TamperUninstallRefused, OccurredAt: time.Now().UTC(),
			Generation: gen, Detail: "the running agent refused the uninstall code it was sent"}
		if qerr := tamper.QueueReport(a.cfg.DataDir, r); qerr != nil {
			a.log.Warn("could not queue a tamper report", "err", qerr)
		}
		a.log.Warn("refused to release service protection", "err", err)
		return err
	}
	a.log.Info("service protection released for an uninstall with a valid code")
	return nil
}
