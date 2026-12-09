package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"runtime"
	"time"

	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/agent/scriptrun"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Glue for the patch operations of PRD 10.4, 22, 35 and 41: pre/post-install
// scripts, Wake-on-LAN, diagnostics bundles and disk-encryption escrow. The
// logic is in internal/agent/patch; this file connects it to the agent's
// script runner and command channel.

// runPatchScript runs a pre/post-install script from a verified patch
// ticket. The workspace's script switch, as the signed ops document says it,
// is checked here too: with scripts off, the script does not run, and a
// pre-script that does not run stops the install.
func (a *Agent) runPatchScript(ctx context.Context, job protocol.ScriptJob) protocol.ScriptResult {
	refuse := func(why string) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: job.RunID, Mode: job.Mode, Script: &protocol.ScriptStep{ExitCode: -1, Error: why}}
	}
	if !a.scriptExecutionOn(ctx) {
		return refuse("script execution is switched off for this organisation")
	}
	if a.cfg.UserMode {
		return refuse(scriptrun.ErrUserInstall.Error())
	}
	r := &scriptrun.Runner{
		DataDir: a.cfg.DataDir, DeviceID: a.id.DeviceID,
		Pinned: ed25519.PublicKey(a.id.BundleSigningKey),
	}
	return r.Run(ctx, job)
}

func resultOf(v any, err error) protocol.CommandResult {
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	body, merr := json.Marshal(v)
	if merr != nil {
		return protocol.CommandResult{Error: "could not encode the result"}
	}
	return protocol.CommandResult{Result: body}
}

// answerWakeOnLAN sends magic packets on this device's own network.
func (a *Agent) answerWakeOnLAN(payload json.RawMessage) protocol.CommandResult {
	var p protocol.WakeOnLANPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed wake payload"}
	}
	n, err := patchengine.SendWake(p, patchengine.SystemNICs(), patchengine.UDPWakeSender)
	if err == nil {
		a.log.Info("sent Wake-on-LAN packets", "count", n, "broadcast", p.Broadcast)
	}
	return resultOf(protocol.WakeOnLANResult{Sent: n}, err)
}

// answerPatchDiagnostics builds, seals and returns the diagnostics bundle.
func (a *Agent) answerPatchDiagnostics(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.DiagnosticsPayload
	if err := json.Unmarshal(payload, &p); err != nil || len(p.PublicKey) != 32 {
		return protocol.CommandResult{Error: "malformed diagnostics payload"}
	}
	if a.patchMgr != nil {
		return resultOf(a.patchMgr.SealedDiagnostics(ctx, p))
	}
	plain, err := patchengine.BuildDiagnostics(ctx, patchengine.DiagnosticsInput{
		GOOS: runtime.GOOS, Logs: patchengine.DiagLogs(runtime.GOOS), Now: time.Now(), Request: p,
	})
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	sealed, err := protocol.SealTo(p.PublicKey, plain)
	return resultOf(protocol.DiagnosticsResult{Sealed: sealed, Size: len(plain)}, err)
}

// answerEncryption reads, escrows or (Windows) turns on disk encryption.
func (a *Agent) answerEncryption(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.EncryptionPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed encryption payload"}
	}
	if p.Step != protocol.EncryptionEnableStart && len(p.PublicKey) != 32 {
		return protocol.CommandResult{Error: "the request carries no sealing key"}
	}
	if a.cfg.UserMode {
		return protocol.CommandResult{Error: "a per-user install cannot read or change disk encryption"}
	}
	return resultOf(patchengine.HandleEncryption(ctx, patchengine.SystemEncryption(), p))
}
