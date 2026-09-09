// Package policy holds the policy model and its evaluator.
//
// Like detection, this package is compiled into both the agent and the server so
// that the console's policy simulator produces exactly the verdict the endpoint
// will produce. A simulator that disagrees with the endpoint is worse than no
// simulator; see docs/POLICY_MODEL.md §3.
package policy

import "time"

// Verdict is what the agent does with an intercepted operation.
type Verdict string

const (
	Allow      Verdict = "allow"
	Log        Verdict = "log"
	Warn       Verdict = "warn"
	Justify    Verdict = "justify"
	Approve    Verdict = "approve"
	Block      Verdict = "block"
	Quarantine Verdict = "quarantine"
	Encrypt    Verdict = "encrypt"
)

// Channel is the data-movement path an operation took.
type Channel string

const (
	USB           Channel = "usb"
	Print         Channel = "print"
	Clipboard     Channel = "clipboard"
	BrowserUpload Channel = "browser_upload"
	Email         Channel = "email"
	CloudSync     Channel = "cloud_sync"
	NetworkShare  Channel = "network_share"
	Archive       Channel = "archive"
	Screenshot    Channel = "screenshot"
	AIPrompt      Channel = "ai_prompt"
)

// EvidenceMode controls how much of a match leaves the endpoint. Tenant-gated,
// and surfaced in the console rather than hidden in a config file, because it is
// the first thing a privacy reviewer asks about.
type EvidenceMode string

const (
	EvidenceNone     EvidenceMode = "none"
	EvidenceRedacted EvidenceMode = "redacted"
	EvidenceFull     EvidenceMode = "full"
)

// Policy is one rule. Policies are immutable once published: editing writes a
// new version, and incidents reference the exact version that produced them.
type Policy struct {
	ID       string `json:"id"`
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Severity string `json:"severity"`
	Order    int    `json:"order"` // lower evaluates first; ties broken by ID

	Match      Condition   `json:"match"`
	Action     Action      `json:"action"`
	Exceptions []Exception `json:"exceptions,omitempty"`
}

// Action is what happens when Match is satisfied.
type Action struct {
	Verdict         Verdict      `json:"verdict"`
	NotifyUser      bool         `json:"notify_user"`
	Message         string       `json:"message"`
	CreateIncident  bool         `json:"create_incident"`
	CaptureEvidence EvidenceMode `json:"capture_evidence"`
}

// Exception suppresses a policy for a subset of subjects or devices. Exceptions
// are time-bounded on purpose: a permanent exception is a policy change, and it
// should go through the same review.
type Exception struct {
	Subject Subject    `json:"subject"`
	Device  DeviceSel  `json:"device,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	Ticket  string     `json:"ticket,omitempty"`
	Reason  string     `json:"reason,omitempty"`
}

func (e Exception) active(at time.Time) bool {
	return e.Expires == nil || at.Before(*e.Expires)
}

// --- Conditions -----------------------------------------------------------

// Condition is a node in a policy's condition tree. Exactly one field is set.
type Condition struct {
	All []Condition `json:"all,omitempty"`
	Any []Condition `json:"any,omitempty"`
	Not *Condition  `json:"not,omitempty"`

	Channel     []Channel       `json:"channel,omitempty"`
	Data        *DataCondition  `json:"data,omitempty"`
	Subject     *Subject        `json:"subject,omitempty"`
	Device      *DeviceSel      `json:"device,omitempty"`
	Destination *DestinationSel `json:"destination,omitempty"`
	Application *ApplicationSel `json:"application,omitempty"`
}

// DataCondition matches on what the detection engine found.
type DataCondition struct {
	Detector      string  `json:"detector,omitempty"`
	Label         string  `json:"label,omitempty"`
	MinCount      int     `json:"min_count,omitempty"`
	MinConfidence float64 `json:"min_confidence,omitempty"`
}

type Subject struct {
	Users       []string `json:"users,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Departments []string `json:"departments,omitempty"`
}

type DeviceSel struct {
	IDs  []string `json:"ids,omitempty"`
	Tags []string `json:"tags,omitempty"`
	OS   []string `json:"os,omitempty"`
}

type DestinationSel struct {
	Kinds   []string `json:"kinds,omitempty"`   // removable, printer, domain, share
	Domains []string `json:"domains,omitempty"` // supports "*.example.com"
	USBVIDs []string `json:"usb_vids,omitempty"`
	USBPIDs []string `json:"usb_pids,omitempty"`
	Serials []string `json:"serials,omitempty"`
}

type ApplicationSel struct {
	Processes  []string `json:"processes,omitempty"`
	Publishers []string `json:"publishers,omitempty"`
	Signed     *bool    `json:"signed,omitempty"`
}

// Bundle is the compiled, signed policy set distributed to a device group.
type Bundle struct {
	TenantID      string    `json:"tenant_id"`
	DeviceGroupID string    `json:"device_group_id"`
	Version       int64     `json:"version"` // monotonic; agents reject rollbacks
	CompiledAt    time.Time `json:"compiled_at"`
	Policies      []Policy  `json:"policies"`
	// DefaultVerdict applies when no policy matches.
	DefaultVerdict Verdict `json:"default_verdict"`
	// FailOpen controls shim behaviour when user mode does not answer in time.
	// Default true, deliberately; see docs/adr/0004-agent-safety.md.
	FailOpen  bool   `json:"fail_open"`
	Signature []byte `json:"signature"`
}
