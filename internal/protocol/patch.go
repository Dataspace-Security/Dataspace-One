package protocol

import (
	"encoding/json"
	"time"
)

// PatchTicketVersion is the PatchTicket.V this build issues and accepts.
const PatchTicketVersion = 1

// Patch operations a ticket can authorise.
const (
	PatchOpInstall  = "install"
	PatchOpRollback = "rollback"
	// PatchOpRepair re-runs the installer against a product that is already
	// present. It still carries the payload, unlike a rollback.
	PatchOpRepair = "repair"
	// PatchOpPrestage authorises DOWNLOAD ONLY: the endpoint may fetch the
	// payload vendor-first, check it against the signed hash and keep it in
	// its staging store while the deployment waits for approval. It is never
	// an install authorisation: the agent's install, repair and rollback
	// paths refuse it, and an install starts only once the approved install
	// ticket for the same deployment and hash replaces it.
	PatchOpPrestage = "prestage"
)

// PatchPrestageTTL is how long a pre-staged payload may wait for approval on
// the endpoint. The server signs prestage tickets for this long and the agent
// drops a pre-staged payload whose ticket is older, whatever it heard since.
const PatchPrestageTTL = 14 * 24 * time.Hour

// OperationHasPayload reports whether the agent must download the package
// file before it acts. A rollback uses the product code or KB already on
// the machine. A prestage has a payload but never acts on it.
func OperationHasPayload(op string) bool {
	return op == PatchOpInstall || op == PatchOpRepair || op == PatchOpPrestage
}

// Reboot policies a DeliveryPolicy can carry.
const (
	RebootNever      = "never"
	RebootInWindow   = "in_window"
	RebootAtDeadline = "at_deadline"
)

// ApprovalRef names one person who approved the package or the deployment the
// ticket was issued for. The agent only checks that the list is non-empty; the
// names are evidence for the endpoint's own log.
type ApprovalRef struct {
	By string `json:"by"`
	At string `json:"at"`
}

// DeliveryPolicy is how and when the endpoint may act on a ticket. It is part of
// the signed bytes, so a hostile transport cannot widen a window or drop a
// deadline.
type DeliveryPolicy struct {
	// DeadlineAt is when the install becomes mandatory. Nil means no deadline.
	DeadlineAt *time.Time `json:"deadline_at,omitempty"`
	// WindowStart and WindowEnd are the HH:MM maintenance window (in
	// WindowTimezone, or UTC when empty). Both empty means no window.
	WindowStart    string   `json:"window_start,omitempty"`
	WindowEnd      string   `json:"window_end,omitempty"`
	WindowDays     []string `json:"window_days,omitempty"`
	WindowTimezone string   `json:"window_timezone,omitempty"`
	// BandwidthKbps caps the download rate. 0 means unlimited.
	BandwidthKbps int `json:"bandwidth_kbps,omitempty"`
	// RebootPolicy is one of never, in_window, at_deadline.
	RebootPolicy string `json:"reboot_policy,omitempty"`
	// AdminOnly: only an administrator trigger (not an end user) may start the
	// install.
	AdminOnly bool `json:"admin_only,omitempty"`
	// IgnoreWindows: an emergency deployment that installs outside the window.
	IgnoreWindows bool `json:"ignore_windows,omitempty"`
	// DeferStepMinutes is how far one user deferral pushes the install.
	DeferStepMinutes int `json:"defer_step_minutes,omitempty"`
	// PolicyRev increments whenever the deployment's delivery policy changes.
	PolicyRev int `json:"policy_rev,omitempty"`
	// RestartAllowed is false when the maintenance window forbids restarts.
	RestartAllowed   bool `json:"restart_allowed,omitempty"`
	RestartForbidden bool `json:"restart_forbidden,omitempty"`
}

// PatchTicket is the server's signed statement that THIS device may install (or
// roll back) THIS package as part of THIS deployment. It is the signed manifest
// reference the fail-safe patch path verifies before it touches the machine.
//
// It is signed with the deployment patch_signing_key, not with the per-tenant
// policy key, so patch trust and policy trust stay separate. Package is the
// manifest.Package JSON the server approved, embedded so the agent installs
// exactly what was signed; protocol does not import the manifest package, so it
// travels as raw JSON.
type PatchTicket struct {
	V            int             `json:"v"`
	TicketID     string          `json:"ticket_id"`
	TenantID     string          `json:"tenant_id"`
	DeviceID     string          `json:"device_id"`
	DeploymentID string          `json:"deployment_id"`
	PackageID    string          `json:"package_id"`
	Kind         string          `json:"kind,omitempty"`
	Operation    string          `json:"operation"`
	SHA256       string          `json:"sha256"`
	Size         int64           `json:"size"`
	FileName     string          `json:"file_name"`
	Package      json.RawMessage `json:"package"`
	ApprovalRefs []ApprovalRef   `json:"approval_refs"`
	Policy       DeliveryPolicy  `json:"policy"`
	IssuedAt     time.Time       `json:"issued_at"`
	NotAfter     time.Time       `json:"not_after"`
	KeyID        string          `json:"key_id"`
	// KeepAppsOpen: before an application update the agent may keep the app's
	// open windows running (services are always stopped and restarted).
	// Older agents ignore this field.
	KeepAppsOpen bool `json:"keep_apps_open,omitempty"`
	// HealthChecks are fixed post-install checks. Older agents ignore this field.
	HealthChecks []HealthCheck `json:"health_checks,omitempty"`
	// PreScript and PostScript run before and after the installer
	// (patchops.go). A failing pre-script stops this device's install.
	PreScript  *PatchScript `json:"pre_script,omitempty"`
	PostScript *PatchScript `json:"post_script,omitempty"`
}

// SignedPatchTicket is the wire form: the exact signed bytes, never a
// re-serialisation, plus the detached Ed25519 signature and the id of the key
// that made it.
type SignedPatchTicket struct {
	Ticket    []byte `json:"ticket"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"key_id"`
}

// HealthCheck is a fixed, non-executable post-install check. Older agents
// ignore it.
type HealthCheck struct {
	Type string `json:"type"` // service_running | tcp_listening | process_running | http_ok | db_connect (protocol/healthcheck.go)
	Name string `json:"name"` // service, port, process, local URL or database address
}
