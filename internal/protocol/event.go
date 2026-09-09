// Package protocol holds the wire types shared by the agent and the control
// plane. See docs/AGENT_PROTOCOL.md.
//
// Compatibility rules, enforced by review:
//   - Unknown fields are ignored in both directions.
//   - New fields are additive only. Removing or retyping a field requires a
//     Schema bump, because fleets do not upgrade atomically.
package protocol

import "time"

// Schema is the current event envelope version.
const Schema = 1

// Event is what the agent reports. It carries metadata and detection results —
// never file contents. Redacted evidence travels in Evidence, and only when the
// tenant has enabled it for the policy that fired.
type Event struct {
	Schema     int       `json:"schema"`
	EventID    string    `json:"event_id"` // client-generated UUIDv7; the server dedupes on it
	DeviceID   string    `json:"device_id"`
	OccurredAt time.Time `json:"occurred_at"`
	SentAt     time.Time `json:"sent_at"`

	Channel   string `json:"channel"`
	Operation string `json:"operation"`

	Actor          Actor          `json:"actor"`
	Object         Object         `json:"object"`
	Destination    Destination    `json:"destination,omitempty"`
	Classification Classification `json:"classification"`
	Matches        []MatchSummary `json:"matches,omitempty"`
	Verdict        VerdictSummary `json:"verdict"`
	Agent          AgentInfo      `json:"agent"`

	// Evidence is encrypted client-side and stripped from all server logs.
	Evidence []byte `json:"evidence,omitempty"`
}

type Actor struct {
	User    string `json:"user"`
	SID     string `json:"sid,omitempty"`
	Process string `json:"process,omitempty"`
}

type Object struct {
	Path         string `json:"path"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256,omitempty"`
	Fuzzy        string `json:"fuzzy,omitempty"`
	DetectedType string `json:"detected_type,omitempty"`
}

type Destination struct {
	Kind   string `json:"kind"`
	VID    string `json:"vid,omitempty"`
	PID    string `json:"pid,omitempty"`
	Serial string `json:"serial,omitempty"`
	Volume string `json:"volume,omitempty"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
}

type Classification struct {
	Label      string  `json:"label"`
	Confidence float64 `json:"confidence"`
}

// MatchSummary is the aggregate form of detection results. Individual match
// offsets stay on the endpoint; the server only needs to know what was found and
// how much of it.
type MatchSummary struct {
	Detector   string  `json:"detector"`
	Count      int     `json:"count"`
	Confidence float64 `json:"confidence"`
}

type VerdictSummary struct {
	Action        string `json:"action"`
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
	Justification string `json:"justification,omitempty"`
	Enforced      bool   `json:"enforced"` // false in monitor mode
}

type AgentInfo struct {
	Version       string `json:"version"`
	BundleVersion int64  `json:"bundle_version"`
	Mode          string `json:"mode"` // "monitor" | "enforce"
}

// Heartbeat reports liveness and health. The counters are how staged rollouts
// decide whether to promote a release; see docs/adr/0004-agent-safety.md.
type Heartbeat struct {
	DeviceID      string    `json:"device_id"`
	SentAt        time.Time `json:"sent_at"`
	AgentVersion  string    `json:"agent_version"`
	BundleVersion int64     `json:"bundle_version"`
	Mode          string    `json:"mode"`
	Health        Health    `json:"health"`
}

type Health struct {
	UptimeSeconds  int64   `json:"uptime_seconds"`
	CPUPercent     float64 `json:"cpu_percent"`
	RSSBytes       int64   `json:"rss_bytes"`
	SpoolDepth     int     `json:"spool_depth"`
	SpoolBytes     int64   `json:"spool_bytes"`
	VerdictTimeout int64   `json:"verdict_timeouts"` // shim gave up and failed open
	Crashes        int64   `json:"crashes"`
	ShimHealthy    bool    `json:"shim_healthy"`
	ExtensionOK    bool    `json:"extension_ok"` // browser extension present and reporting
}

// EnrollRequest is sent once, carrying a short-lived tenant enrollment token.
type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	MachineID       string `json:"machine_id"` // stable, hardware-derived; dedupes reinstalls
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	OSVersion       string `json:"os_version"`
	AgentVersion    string `json:"agent_version"`
	CSR             []byte `json:"csr"`
}

type EnrollResponse struct {
	DeviceID    string `json:"device_id"`
	Certificate []byte `json:"certificate"`
	CAChain     []byte `json:"ca_chain"`
	// SigningPublicKey is the Ed25519 key the agent pins to verify policy
	// bundles. Delivered here, over a connection authenticated by an enrollment
	// token, so bundle trust does not depend on the transport afterwards.
	SigningPublicKey []byte    `json:"signing_public_key,omitempty"`
	ServerTime       time.Time `json:"server_time"`
	BundleVersion    int64     `json:"policy_bundle_version"`
}

// EventBatch is the upload unit: 30 s, 100 events, or 1 MB, whichever comes first.
type EventBatch struct {
	Events []Event `json:"events"`
}

// BatchAck reports per-event outcomes so the agent knows exactly what to drop
// from its spool. Partial success is normal and must not cause a full resend.
type BatchAck struct {
	Accepted  []string          `json:"accepted"`
	Duplicate []string          `json:"duplicate"`
	Rejected  map[string]string `json:"rejected,omitempty"` // event_id → reason
}
