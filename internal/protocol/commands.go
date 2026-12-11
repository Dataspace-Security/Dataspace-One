package protocol

import (
	"encoding/json"
	"time"
)

// CommandKindQuery and CommandKindLabel are the two kinds this agent
// answers today. The others docs/AGENT_PROTOCOL.md has named since it was
// written -- scan now, collect diagnostics, update, uninstall -- are not
// implemented; naming each constant here rather than leaving a bare string
// scattered through call sites is what makes that honestly checkable later,
// the same reason detection.Restricted is a named value and not just the
// string "RESTRICTED".
const CommandKindQuery = "query"

// CommandKindLabel asks the agent to set or clear a <path>.dlplabel
// sidecar -- the console-dispatched side of the same floor dssonectl label
// set/clear writes from a terminal on the endpoint. Unlike
// CommandKindQuery, which only answers a question, this changes what the
// device's own decision loop and discovery scanner do with the file
// afterward. See docs/features/01-detection-classification.md ("User-applied
// classification").
const CommandKindLabel = "label"

// CommandKindUpdate, CommandKindUninstall and CommandKindPatchStatus are the
// patch-management command kinds the console dispatches to an endpoint
// running the folded offline-patcher install engine (internal/agent/patch).
// Named here rather than left as bare strings for the same reason
// CommandKindQuery and CommandKindLabel are -- so docs/AGENT_PROTOCOL.md's
// "update, uninstall" are honestly checkable against a constant, not a
// scattered literal. The agent-side dispatch is deliberately NOT wired here:
// FEAT-002 adds the answerCommand switch cases once the install engine is
// untagged, so these constants and their payload/result types can land
// without depending on that engine compiling.
const (
	// CommandKindUpdate asks the agent to install a specific approved,
	// entitled patch package. Fail-safe: the agent installs only a package
	// it can verify against the signed bundle's entitlements, never an
	// arbitrary one (ADR-0004).
	CommandKindUpdate = "update"
	// CommandKindUninstall asks the agent to roll a package back off the
	// endpoint (wusa /uninstall, msiexec /x), the inverse of an update.
	CommandKindUninstall = "uninstall"
	// CommandKindPatchStatus asks the agent to report the current install
	// state of one or more packages without changing anything -- the patch
	// counterpart of the read-only query command.
	CommandKindPatchStatus = "patch_status"
	// CommandKindInstallStaged asks the agent to install a package it has
	// already downloaded, verified and staged (a user click, a deadline or an
	// admin trigger). Consumed by the staged-install flow.
	CommandKindInstallStaged = "install_staged"
	// CommandKindRemoveAgent asks the agent to remove itself from the
	// machine: the service, a per-user install, and any isolation rules it
	// wrote. It is not CommandKindUninstall, which removes a patch package.
	// The command arrives on the agent's own authenticated channel, which is
	// the authorisation; a person at the keyboard still uses the uninstall
	// code.
	CommandKindRemoveAgent = "remove_agent"
	// CommandKindRestartAgent asks the agent to restart itself: the DSS ONE
	// service only, never the computer. It answers first, then stops cleanly
	// and exits so the service manager starts it again (systemd
	// Restart=always, launchd KeepAlive, Windows service recovery). No payload.
	CommandKindRestartAgent = "restart_agent"
)

// RemoveAgentPayload is a Command's payload when Kind is
// CommandKindRemoveAgent. Reason is the note the administrator wrote, stored
// with the command. The agent does not interpret it.
type RemoveAgentPayload struct {
	Reason string `json:"reason"`
}

// InstallStagedPayload is a Command's payload when Kind is
// CommandKindInstallStaged. It names the staged assignment; the agent still
// re-verifies the signed ticket it holds for it before installing.
type InstallStagedPayload struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	// TriggerID identifies this trigger so a retry is idempotent.
	TriggerID string `json:"trigger_id,omitempty"`
	// RequestedBy is who asked (a user, or "system:deadline").
	RequestedBy string `json:"requested_by,omitempty"`
	// IgnoreWindow lets an authorised trigger install outside the maintenance
	// window.
	IgnoreWindow bool `json:"ignore_window,omitempty"`
}

// UpdatePayload is a Command's payload when Kind is CommandKindUpdate. Update
// now means "deliver this signed assignment": download, verify and stage; the
// install happens on a trigger or at the deadline. Like
// QueryPayload it is a fixed, agent-known shape -- never an arbitrary command
// line. The agent resolves PackageID against the packages the folded install
// engine already knows (internal/patch/manifest.Package.PackageID); KB is the
// Windows update identifier the same engine tracks (Package.KB), carried so a
// console that only has the KB can still name the target.
type UpdatePayload struct {
	// PackageID is the manifest package to install, matching
	// manifest.Package.PackageID.
	PackageID string `json:"package_id"`
	// KB is the Windows update identifier (e.g. "KB5031234"), matching
	// manifest.Package.KB. Empty for non-Windows or non-KB packages.
	KB string `json:"kb,omitempty"`
	// Ticket is the server-signed, device-bound assignment. Without it the
	// agent refuses the command (fail-safe). The agent verifies it against the
	// patch signing keys pinned at enrollment before doing anything else.
	Ticket *SignedPatchTicket `json:"ticket,omitempty"`
}

// UninstallPayload is a Command's payload when Kind is CommandKindUninstall.
// Same fixed shape as UpdatePayload: the package to remove, by the same
// identifiers the install engine tracks, plus the signed ticket (Operation
// "rollback") authorising the removal.
type UninstallPayload struct {
	// PackageID is the manifest package to remove, matching
	// manifest.Package.PackageID.
	PackageID string `json:"package_id"`
	// KB is the Windows update identifier, matching manifest.Package.KB.
	// Empty for non-Windows or non-KB packages.
	KB string `json:"kb,omitempty"`
	// Ticket is the signed rollback assignment; see UpdatePayload.Ticket.
	Ticket *SignedPatchTicket `json:"ticket,omitempty"`
}

// PatchStatusResult is the answer to a patch_status command: the per-package
// states the folded install engine already tracks. The fields mirror the
// engine's own install Result (internal/agent/patch: State, ExitCode, Detail)
// plus the package identifiers (PackageID, KB) so a console can tie each state
// back to the package it asked about.
type PatchStatusResult struct {
	Packages []PackageState `json:"packages"`
}

// PackageState is one package's install state, mirroring the install engine's
// Result (State/ExitCode/Detail) with the identifiers the engine keys on.
type PackageState struct {
	// PackageID is the manifest package this state is for.
	PackageID string `json:"package_id"`
	// KB is the Windows update identifier, empty when not applicable.
	KB string `json:"kb,omitempty"`
	// State is the target state: one of "assigned", "downloading", "staged",
	// "installing", "installed", "failed", "deferred" or "pending_reboot" (the
	// PatchState* constants), or "not_applicable" from patch_status inventory
	// (see internal/agent/patch.Result).
	State string `json:"state"`
	// ExitCode is the installer exit code the engine recorded (0 on success).
	ExitCode int `json:"exit_code,omitempty"`
	// Detail is the engine's human-readable note for this state.
	Detail string `json:"detail,omitempty"`
}

// Command is one operator command, as the agent's long-poll receives it.
type Command struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// CommandBatch answers the agent's long-poll: everything queued since the
// cursor it sent.
type CommandBatch struct {
	Commands []Command `json:"commands"`
	// Cursor is what the agent's next poll should send as `since`. Distinct
	// from "the last command's CreatedAt" so an empty batch (the ordinary
	// long-poll timeout) still advances the cursor to the moment this
	// response was built, rather than the agent re-asking about a window
	// that has already been checked and found empty.
	Cursor time.Time `json:"cursor"`
	// Enforcement is the tenant's kill switch as of AsOf. Carried on the
	// command long-poll -- which answers at least every thirty seconds -- so
	// the switch reaches the fleet in well under a heartbeat interval. Nil
	// from a server that predates it.
	Enforcement *EnforcementSwitch `json:"enforcement,omitempty"`
}

// EnforcementSwitch is the kill switch as the server last read it. AsOf
// orders it against the same fact on the heartbeat, so a slightly older
// answer arriving later does not undo a newer one.
type EnforcementSwitch struct {
	Disabled bool      `json:"disabled"`
	Reason   string    `json:"reason,omitempty"`
	AsOf     time.Time `json:"as_of"`
}

// QueryPayload is a Command's payload when Kind is CommandKindQuery.
type QueryPayload struct {
	// Table names which fixed, agent-known fact set to answer with -- never
	// arbitrary SQL or a free-text question. See docs/POLICY_MODEL.md and
	// docs/AGENT_PROTOCOL.md for why the query surface is a fixed table list
	// rather than anything more expressive: a device answering an operator's
	// query is exactly the shape of capability a compromised or spoofed
	// control plane would want to abuse, and a fixed answer set bounds what
	// answering one can ever be made to do.
	Table string `json:"table"`
}

// CommandResult is what the agent posts back.
type CommandResult struct {
	// Exactly one of Result and Error is set. The agent decides which --
	// never both, and never neither once it has attempted an answer.
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// DeviceInfoResult is the answer to QueryPayload{Table: "device_info"} --
// the one query table this agent answers today. Every field is either
// already in the agent's own memory or a stdlib call away; answering costs
// nothing beyond assembling what a heartbeat already carries.
//
// No OSVersion field, deliberately: the detailed version probe
// (RtlGetVersion on Windows, `uname -r` elsewhere) lives in cmd/dssone-agent's
// enrollment path today and is not yet shared with the running agent
// package. A field that answering never fills would be exactly the
// "declared and fed by nothing" shape this codebase's own history keeps
// finding and fixing -- so it is not declared until it is real.
type DeviceInfoResult struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	AgentVersion  string `json:"agent_version"`
	Mode          string `json:"mode"`
	BundleVersion int64  `json:"bundle_version"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// LabelPayload is a Command's payload when Kind is CommandKindLabel.
type LabelPayload struct {
	// Path is the file the floor applies to, exactly as it exists on the
	// device's own filesystem -- the console only ever has this path
	// because an earlier scan or event already reported it for this
	// device, the same trust boundary the query command already extends to
	// an operator-chosen table name.
	Path string `json:"path"`
	// Label names the floor to set, one of detection's four built-in names
	// (case-insensitive, same as dssonectl label set). Empty clears any
	// existing floor instead of setting one -- the same two operations
	// dssonectl label exposes as set/clear, chosen by whether this field is
	// empty rather than a second command kind, since the agent-side effect
	// is one code path either way.
	Label string `json:"label,omitempty"`
}

// LabelResult is the answer to a label command.
type LabelResult struct {
	Path string `json:"path"`
	// Label is the floor that was set, empty when this answer is a clear.
	Label   string `json:"label,omitempty"`
	Cleared bool   `json:"cleared,omitempty"`
}
