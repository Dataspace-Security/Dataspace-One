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
// sidecar -- the console-dispatched side of the same floor dsctl label
// set/clear writes from a terminal on the endpoint. Unlike
// CommandKindQuery, which only answers a question, this changes what the
// device's own decision loop and discovery scanner do with the file
// afterward. See docs/features/01-detection-classification.md ("User-applied
// classification").
const CommandKindLabel = "label"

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
	// (case-insensitive, same as dsctl label set). Empty clears any
	// existing floor instead of setting one -- the same two operations
	// dsctl label exposes as set/clear, chosen by whether this field is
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
