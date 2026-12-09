package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Pre- and post-install scripts (PRD 10.4).
//
// A deployment may carry a script from the workspace's script library to run
// before the installer and one after it. They arrive inside the signed patch
// ticket, so by the time this code sees one the ticket's signature, device,
// expiry and approval have been verified: the body is exactly what an
// approver saw. They run through the agent's script runner (the same
// minimal environment, working directory, timeout and output cap as any
// script from the library), not a shell of this package's own.
//
// A pre-script that exits non-zero, times out or cannot run stops this
// device's install; a post-script's result is recorded and reported but does
// not turn a successful install into a failure.

// ScriptRunner runs one script job and returns what happened. The agent
// wires internal/agent/scriptrun.Runner.Run.
type ScriptRunner func(ctx context.Context, job protocol.ScriptJob) protocol.ScriptResult

// outputTail is how much of a script's output is kept with the target.
const outputTail = 2000

// runPatchScript runs one phase's script and sums up its outcome.
func (m *Manager) runPatchScript(ctx context.Context, tk protocol.PatchTicket, phase string, ps *protocol.PatchScript) protocol.PatchScriptOutcome {
	out := protocol.PatchScriptOutcome{Phase: phase, ScriptID: ps.ScriptID, Version: ps.Version}
	if m.opt.Scripts == nil {
		out.Error = "this agent has no script runner"
		out.ExitCode = -1
		return out
	}
	now := m.now()
	job := protocol.ScriptJob{
		TenantID: tk.TenantID, DeviceID: tk.DeviceID,
		// One run id per ticket and phase: the runner's replay ledger is for
		// console runs, and a retried install is a new ticket.
		RunID:    tk.TicketID + "-" + phase,
		ScriptID: ps.ScriptID, Version: ps.Version, Name: ps.Name,
		Shell: ps.Shell, Tier: ps.Tier, Mode: protocol.ScriptModeRun, Body: ps.Body,
		TimeoutSeconds: ps.TimeoutSeconds, IssuedAt: now, ExpiresAt: tk.NotAfter,
	}
	start := time.Now()
	res := func() (r protocol.ScriptResult) {
		defer func() {
			if v := recover(); v != nil {
				r = protocol.ScriptResult{Script: &protocol.ScriptStep{ExitCode: -1, Error: fmt.Sprintf("script runner panicked: %v", v)}}
			}
		}()
		return m.opt.Scripts(context.WithoutCancel(ctx), job)
	}()
	out.DurationMS = time.Since(start).Milliseconds()
	if st := res.Script; st != nil {
		out.ExitCode, out.TimedOut, out.Error = st.ExitCode, st.TimedOut, st.Error
		text := st.Stdout
		if st.Stderr != "" {
			text = strings.TrimSpace(text + "\n" + st.Stderr)
		}
		if len(text) > outputTail {
			text = text[len(text)-outputTail:]
		}
		out.Output = strings.ToValidUTF8(text, "")
	} else {
		out.Error = "the script did not run"
	}
	if out.Error != "" && out.ExitCode == 0 {
		out.ExitCode = -1
	}
	m.log.Info("patch script finished", "phase", phase, "script", ps.Name, "deployment", tk.DeploymentID,
		"exit_code", out.ExitCode, "timed_out", out.TimedOut, "error", out.Error)
	return out
}

// preScriptDetail is the failed target's detail when its pre-script refused.
func preScriptDetail(o protocol.PatchScriptOutcome) string {
	switch {
	case o.TimedOut:
		return "pre-install script timed out; the install did not start"
	case o.Error != "":
		return "pre-install script could not run (" + o.Error + "); the install did not start"
	}
	return fmt.Sprintf("pre-install script exited %d; the install did not start", o.ExitCode)
}
