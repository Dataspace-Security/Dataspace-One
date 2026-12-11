package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// commandLoop long-polls for operator commands and answers each one.
//
// Errors from Commands are treated the same way policyLoop treats a failed
// poll -- back off and retry -- and ErrUnauthorized too, though slowly: see
// waitAfterRejection.
func (a *Agent) commandLoop(ctx context.Context) {
	backoff := newBackoff()
	var cursor time.Time

	for {
		if ctx.Err() != nil {
			return
		}

		batch, err := a.api().Commands(ctx, cursor)
		switch {
		case errors.Is(err, client.ErrUnauthorized):
			if !a.waitAfterRejection(ctx) {
				return
			}
			continue
		case err != nil:
			wait := backoff.next()
			a.log.Debug("command poll failed", "err", err, "retry_in", wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		backoff.reset()
		cursor = batch.Cursor
		if e := batch.Enforcement; e != nil {
			a.applyEnforcement(e.Disabled, e.Reason, e.AsOf)
		}

		for _, cmd := range batch.Commands {
			a.answerCommand(ctx, cmd)
		}
	}
}

// answerCommand dispatches one command and posts its result. Never returns
// an error to the caller: a command this agent cannot answer is reported
// back as an error result, not dropped silently and not something that
// stops the loop -- the same "one bad input must not take the channel down"
// rule handle() already applies to file content.
func (a *Agent) answerCommand(ctx context.Context, cmd protocol.Command) {
	defer func() {
		if v := recover(); v != nil {
			a.crashes.Add(1)
			a.log.Error("command handling panicked", "command_id", cmd.ID, "kind", cmd.Kind, "panic", v)
			_ = a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Error: "internal error"})
		}
	}()

	result := protocol.CommandResult{}
	switch cmd.Kind {
	case protocol.CommandKindQuery:
		result = a.answerQuery(cmd.Payload)
	case protocol.CommandKindLabel:
		result = a.answerLabel(cmd.Payload)
	case protocol.CommandKindUpdate:
		result = a.answerUpdate(ctx, cmd.Payload)
	case protocol.CommandKindInstallStaged:
		result = a.answerInstallStaged(ctx, cmd.Payload)
	case protocol.CommandKindUninstall:
		result = a.answerUninstall(ctx, cmd.Payload)
	case protocol.CommandKindPatchStatus:
		result = a.answerPatchStatus(ctx)
	case protocol.CommandKindPatchScan:
		result = a.answerPatchScan()
	case protocol.CommandKindScript:
		// Runs off the loop and posts its own answer (scripts.go).
		a.startScript(ctx, cmd)
		return
	case protocol.CommandKindIsolate, protocol.CommandKindRelease:
		result = a.answerIsolation(ctx, cmd.Payload)
	case protocol.CommandKindRetrieveFile:
		result = a.answerRetrieveFile(ctx, cmd.Payload)
	case protocol.CommandKindRemoteSession:
		result = a.answerRemoteSession(ctx, cmd.Payload)
	case protocol.CommandKindQuarantine:
		result = a.answerQuarantine(ctx, cmd.Payload)
	case protocol.CommandKindRemediate:
		result = a.answerRemediate(ctx, cmd.Payload)
	case protocol.CommandKindRemoveAgent:
		result = a.answerRemoveAgent(ctx, cmd.Payload)
	case protocol.CommandKindRestartAgent:
		a.answerRestartAgent(ctx, cmd)
		return
	case protocol.CommandKindWakeOnLAN:
		result = a.answerWakeOnLAN(cmd.Payload)
	case protocol.CommandKindPatchDiagnostics:
		result = a.answerPatchDiagnostics(ctx, cmd.Payload)
	case protocol.CommandKindEncryption:
		result = a.answerEncryption(ctx, cmd.Payload)
	default:
		result.Error = "unsupported command kind: " + cmd.Kind
	}

	if err := a.api().PostCommandResult(ctx, cmd.ID, result); err != nil {
		a.log.Debug("could not post command result", "command_id", cmd.ID, "err", err)
	}
}

// answerRestartAgent restarts the agent, and only the agent: the console's
// "Restart agent". The answer goes first, since a stopped agent cannot send
// it; and the restart happens only once the server has it, or the command
// would still be pending when the agent comes back and restart it again.
func (a *Agent) answerRestartAgent(ctx context.Context, cmd protocol.Command) {
	body, _ := json.Marshal(map[string]string{"status": "restarting"})
	if err := a.api().PostCommandResult(ctx, cmd.ID, protocol.CommandResult{Result: body}); err != nil {
		a.log.Warn("restart requested, but the answer did not reach the server; restarting at the next try", "command_id", cmd.ID, "err", err)
		return
	}
	a.log.Info("restarting the agent: requested from the console", "command_id", cmd.ID)
	go a.restartForUpdate()
}

func (a *Agent) answerQuery(payload json.RawMessage) protocol.CommandResult {
	var q protocol.QueryPayload
	if err := json.Unmarshal(payload, &q); err != nil {
		return protocol.CommandResult{Error: "malformed query payload"}
	}

	switch q.Table {
	case "device_info":
		return a.answerDeviceInfo()
	default:
		return protocol.CommandResult{Error: "unknown table: " + q.Table}
	}
}

func (a *Agent) answerDeviceInfo() protocol.CommandResult {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}

	info := protocol.DeviceInfoResult{
		Hostname:      hostname,
		OS:            runtime.GOOS,
		AgentVersion:  a.loop.Version(),
		Mode:          string(a.cfg.Mode),
		BundleVersion: a.cache.Version(),
		UptimeSeconds: int64(time.Since(a.started).Seconds()),
	}
	body, err := json.Marshal(info)
	if err != nil {
		// Nothing above can fail to marshal; if it somehow did, the operator
		// gets a clear reason rather than a silently empty answer.
		return protocol.CommandResult{Error: "could not encode device_info"}
	}
	return protocol.CommandResult{Result: body}
}

// answerLabel writes or clears a label floor on this device's own
// filesystem -- the same write dssonectl label set/clear performs from a
// terminal here, dispatched from the console instead. Trusts Path the way
// it trusts any operator-issued command: the control plane that can push a
// policy bundle this agent blocks or redacts on can already do far more
// than write a ten-byte sidecar file next to one path it names.
func (a *Agent) answerLabel(payload json.RawMessage) protocol.CommandResult {
	var p protocol.LabelPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed label payload"}
	}
	if p.Path == "" {
		return protocol.CommandResult{Error: "path is required"}
	}

	res := protocol.LabelResult{Path: p.Path}
	if p.Label == "" {
		if err := detection.ClearLabelFloor(p.Path); err != nil {
			return protocol.CommandResult{Error: err.Error()}
		}
		res.Cleared = true
	} else {
		var custom []detection.Label
		if a.cache != nil {
			if b := a.cache.Bundle(); b != nil {
				custom = b.Labels
			}
		}
		label, ok := detection.ParseLabelNameIn(custom, p.Label)
		if !ok {
			return protocol.CommandResult{Error: fmt.Sprintf(
				"%q is not one of this tenant's labels (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED, "+
					"or a custom one configured for this tenant)", p.Label)}
		}
		if err := detection.SetLabelFloor(p.Path, label); err != nil {
			return protocol.CommandResult{Error: err.Error()}
		}
		res.Label = label.Name
	}

	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode label result"}
	}
	return protocol.CommandResult{Result: body}
}

// --- Patch install (folded OS install engine) -------------------------------
//
// These three handlers drive the absorbed offline-patcher install engine
// (internal/agent/patch) over the same long-poll command channel the query and
// label commands use. They are a DISTINCT code path from the DLP decision loop
// and FAIL-SAFE: an install runs only after the signed manifest, payload hash,
// approval and entitlement all check out; on any failure they install nothing
// and return a CommandResult error. This is deliberately the opposite posture
// to the fail-open DLP core -- withholding a patch is safe, withholding DLP
// protection is not (ADR-0004).

// answerUpdate accepts the assignment named by an UpdatePayload. Update means
// "deliver this signed assignment": the engine verifies the ticket and stages
// it (state assigned) and returns at once; the download runs in the background
// and the install happens later, on an admin trigger, the user's choice or the
// deadline. Nothing is installed here. The staged_rollout / multi_os /
// auto_approve patcher add-ons gate WHETHER such a command is issued and how it
// is approved server-side; the agent's job is the fail-safe verification, so it
// never stages on doubt.
func (a *Agent) answerUpdate(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.UpdatePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed update payload"}
	}
	if p.PackageID == "" {
		return protocol.CommandResult{Error: "package_id is required"}
	}
	if a.patch == nil {
		return protocol.CommandResult{Error: "patch engine unavailable"}
	}

	if p.Ticket == nil {
		// Fail-safe: an assignment with no signed ticket is never acted on.
		return protocol.CommandResult{Error: "unsigned assignment refused"}
	}

	rep, err := a.patch.Stage(ctx, patchtypes.Assignment{PackageID: p.PackageID, KB: p.KB}, *p.Ticket)
	if err != nil {
		// Fail-safe: nothing was staged or installed. Report the engine's reason.
		return protocol.CommandResult{Error: err.Error()}
	}
	return patchReportResult(rep)
}

// answerInstallStaged is the administrator trigger: install a package this
// device has already downloaded, verified and staged. The command carries no
// authority of its own. The manager loads the ticket it staged for the named
// deployment and package, verifies it again (signature, device, expiry,
// approval, entitlement), re-hashes the staged file and only then installs; a
// forged, stale or premature command installs nothing.
func (a *Agent) answerInstallStaged(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.InstallStagedPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed install_staged payload"}
	}
	if p.DeploymentID == "" || p.PackageID == "" {
		return protocol.CommandResult{Error: "deployment_id and package_id are required"}
	}
	if a.patch == nil {
		return protocol.CommandResult{Error: "patch engine unavailable"}
	}

	rep, err := a.patch.InstallStaged(ctx, p.DeploymentID, p.PackageID, p.TriggerID, p.IgnoreWindow)
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	res := patchReportResult(rep)
	if rep.State == protocol.PatchStateFailed {
		res.Error = rep.Detail
	}
	return res
}

// answerUninstall removes the package named by an UninstallPayload via the
// engine's UninstallOne, with the same fail-safe refusal when the removal
// cannot be verified against a signed package.
func (a *Agent) answerUninstall(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.UninstallPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed uninstall payload"}
	}
	if p.PackageID == "" {
		return protocol.CommandResult{Error: "package_id is required"}
	}
	if a.patch == nil {
		return protocol.CommandResult{Error: "patch engine unavailable"}
	}

	if p.Ticket == nil {
		return protocol.CommandResult{Error: "unsigned assignment refused"}
	}

	rep, err := a.patch.UninstallOne(ctx, patchtypes.Assignment{PackageID: p.PackageID, KB: p.KB}, *p.Ticket)
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	return patchReportResult(rep)
}

// answerPatchStatus reports the per-package install state from local inventory.
// Unlike update/uninstall this needs no trust material -- it reads what the OS
// already has installed -- so it returns real data.
func (a *Agent) answerPatchStatus(ctx context.Context) protocol.CommandResult {
	if a.patch == nil {
		return protocol.CommandResult{Error: "patch engine unavailable"}
	}
	inv, _, err := a.patch.Status(ctx)
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}

	out := protocol.PatchStatusResult{Packages: make([]protocol.PackageState, 0, len(inv))}
	for _, it := range inv {
		out.Packages = append(out.Packages, protocol.PackageState{
			PackageID: it.ID,
			KB:        kbOf(it),
			State:     "installed", // present in local inventory
			Detail:    it.Name,
		})
	}
	body, err := json.Marshal(out)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode patch status"}
	}
	return protocol.CommandResult{Result: body}
}

// answerPatchScan is the console's "Scan now": the patch manager sends a
// fresh inventory on a sync it starts now, and the software lister sends a
// fresh list. Nothing on the device changes; the answer says which of the
// two will report, since a device without a patch manager (nothing ever
// staged, no patch keys pinned) has only its software list to send.
func (a *Agent) answerPatchScan() protocol.CommandResult {
	var res protocol.PatchScanResult
	if a.patchMgr != nil {
		a.patchMgr.Rescan()
		res.Patch = true
	}
	// A reporter exists even when inventory is switched off; it is not
	// running then, so it will not report.
	if a.software != nil && !a.cfg.SoftwareInventoryDisabled {
		res.Software = a.software.RunNow()
	}
	if !res.Patch && !res.Software {
		return protocol.CommandResult{Error: "no inventory engine runs on this device"}
	}
	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode patch scan"}
	}
	return protocol.CommandResult{Result: body}
}

// kbOf returns the KB identifier for an inventory item when it is a Windows
// update ("kb" kind), empty otherwise.
func kbOf(it patchtypes.InventoryItem) string {
	if it.Kind == "kb" {
		return it.ID
	}
	return ""
}

// patchReportResult maps the engine's per-package Report onto a one-package
// PatchStatusResult for the command reply.
func patchReportResult(rep patchtypes.Report) protocol.CommandResult {
	out := protocol.PatchStatusResult{Packages: []protocol.PackageState{{
		PackageID: rep.PackageID,
		State:     rep.State,
		ExitCode:  rep.ExitCode,
		Detail:    rep.Detail,
	}}}
	body, err := json.Marshal(out)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode patch result"}
	}
	return protocol.CommandResult{Result: body}
}
