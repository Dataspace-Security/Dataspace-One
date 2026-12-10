package protocol

import "time"

// PatchInstallCheckPath is the authenticated, uncached pre-install check.
const PatchInstallCheckPath = "/api/agent/v1/patch/install-check"

type PatchInstallCheckRequest struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
}

type PatchInstallCheckResponse struct {
	Allowed bool `json:"allowed"`
}

// Wire types of the agent patch endpoints (POST /api/agent/v1/patch/sync and
// POST /api/agent/v1/patch/download). They mirror, field for field and tag for
// tag, the server's patchsvc.SyncRequest / SyncResponse / DownloadGrant: the
// agent must not import internal/server/*, so its copy lives here. A change to
// either side is a change to docs/AGENT_PROTOCOL.md.

// Grant modes a PatchDownloadGrant can carry.
const (
	// PatchGrantPresigned: URL is a short-lived single-object GET URL on the
	// object store. It is fetched WITHOUT the device certificate.
	PatchGrantPresigned = "presigned"
	// PatchGrantStream: URL is a path on the control plane (mTLS) that streams
	// the object. Used for a fleet rollout, where the server keeps one copy
	// on disk and each agent stores its own.
	PatchGrantStream = "stream"
	// PatchGrantAgent: URL is the approved package's own https address. The
	// agent downloads and stores it. The server has approved the hash and
	// does not hold the bytes. The signed ticket still decides the hash.
	PatchGrantAgent = "agent"
)

// Target states a device reports (the server's two-phase state machine).
const (
	PatchStateAssigned      = "assigned"
	PatchStateDownloading   = "downloading"
	PatchStateStaged        = "staged"
	PatchStateInstalling    = "installing"
	PatchStateInstalled     = "installed"
	PatchStateFailed        = "failed"
	PatchStateDeferred      = "deferred"
	PatchStatePendingReboot = "pending_reboot"
)

// States of a pre-download (a prestage ticket) as the device reports them.
// They are not target states: a deployment waiting for approval has no
// targets, so these travel in PatchSyncRequest.Prestaged.
const (
	PatchPrestageDownloading = "downloading"
	PatchPrestageDownloaded  = "downloaded"
	PatchPrestageFailed      = "failed"
)

// PatchPrestageReport is the device's report on one pre-download: how far the
// payload of a deployment that is still waiting for approval has come.
type PatchPrestageReport struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	State        string `json:"state"`
	Detail       string `json:"detail,omitempty"`
	BytesDone    int64  `json:"bytes_done,omitempty"`
	BytesTotal   int64  `json:"bytes_total,omitempty"`
	TicketID     string `json:"ticket_id,omitempty"`
}

// PatchDownloadGrant is the answer to a download request. The agent uses ONLY
// Mode and URL from it; the hash and size it enforces come from the signed
// ticket, never from these fields.
type PatchDownloadGrant struct {
	Mode      string    `json:"mode"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	FileName  string    `json:"file_name"`
	// MirrorURL is an optional site copy of the same object, addressed by
	// its sha256. The agent may try it before URL. The signed ticket still
	// decides whether the bytes are the approved package.
	MirrorURL string `json:"mirror_url,omitempty"`
	// Relays are agents at the device's site serving the same object by its
	// sha256 (feature 35), tried first. The agent checks each relay's
	// certificate against the workspace CA and DeviceID; the signed ticket
	// still decides whether the bytes are the approved package.
	Relays []RelayEndpoint `json:"relays,omitempty"`
	// Site is the device's site, the key the agent remembers its nearest
	// source under; Preferred is the source the site last measured as
	// nearest ("relay:<device id>", "peer:<device id>", "mirror",
	// "vendor" or "central"), a hint until the device measures its own.
	Site      string `json:"site,omitempty"`
	Preferred string `json:"preferred,omitempty"`
}

// RelayEndpoint is one relay: its https base URL and its device id, which
// its certificate must name.
type RelayEndpoint struct {
	URL      string `json:"url"`
	DeviceID string `json:"device_id"`
}

// RelayObjectPath is where a gateway relay fetches an object it does not
// hold: GET, mTLS, answered by a redirect to a presigned or vendor URL or by
// the bytes themselves.
const RelayObjectPath = "/api/agent/v1/patch/relay-object/"

// PatchDownloadRequest is the body of POST /api/agent/v1/patch/download.
type PatchDownloadRequest struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
}

// PatchInventoryItem is one installed item in a sync request.
type PatchInventoryItem struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Source      string `json:"source,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Hidden      bool   `json:"hidden,omitempty"`
	View        string `json:"view,omitempty"`
	Provisioned string `json:"provisioned,omitempty"`
	UpgradeCode string `json:"upgrade_code,omitempty"`
	// Ref is the source's own id: a Windows Update update id, a snap
	// revision, a flatpak commit. Older agents omit it.
	Ref string `json:"ref,omitempty"`
}

// PatchTargetReport is the device's report on one assignment.
type PatchTargetReport struct {
	DeploymentID  string `json:"deployment_id"`
	PackageID     string `json:"package_id"`
	State         string `json:"state"`
	Detail        string `json:"detail,omitempty"`
	ExitCode      int    `json:"exit_code,omitempty"`
	Interrupted   bool   `json:"interrupted,omitempty"`    // failed: install outcome unconfirmed after restart
	FromSite      bool   `json:"from_site,omitempty"`      // staged: payload came from the site mirror
	DeferredUntil string `json:"deferred_until,omitempty"` // RFC3339
	DeferCount    int    `json:"defer_count,omitempty"`
	Trigger       string `json:"trigger,omitempty"` // user | deadline | admin | window
	BytesDone     int64  `json:"bytes_done,omitempty"`
	BytesTotal    int64  `json:"bytes_total,omitempty"`
	TicketID      string `json:"ticket_id,omitempty"`
	// FailureClass is the failclass.Class of a failed install, as the agent
	// saw it (PRD 22). Older agents leave it out.
	FailureClass string `json:"failure_class,omitempty"`
	// Scripts are the pre/post-install script outcomes.
	Scripts []PatchScriptOutcome `json:"scripts,omitempty"`
}

// PatchInterruptedDetail is also recognized for agents predating the typed
// Interrupted report flag.
const PatchInterruptedDetail = "the agent stopped while this install was running; the outcome is unknown and it was not retried automatically"

// PatchSyncRequest is a device's periodic patch check-in.
type PatchSyncRequest struct {
	Hostname      string               `json:"hostname,omitempty"`
	OS            string               `json:"os,omitempty"`
	OSVersion     string               `json:"os_version,omitempty"`
	Build         int                  `json:"build,omitempty"`
	Arch          string               `json:"arch,omitempty"`
	AgentVersion  string               `json:"agent_version,omitempty"`
	RebootPending bool                 `json:"reboot_pending,omitempty"`
	Inventory     []PatchInventoryItem `json:"inventory,omitempty"`
	Targets       []PatchTargetReport  `json:"targets,omitempty"`
	// KeyRotationSeq is the last patch-key rotation sequence this device has
	// applied. The server sends only documents with a higher sequence.
	KeyRotationSeq int64 `json:"key_rotation_seq,omitempty"`
	// NoPatchKeys is true when this device pins no patch signing key (it
	// enrolled while the patch control plane was off). The server then adds
	// a KeyBootstrap to the response. Older agents omit it and get none.
	NoPatchKeys bool `json:"no_patch_keys,omitempty"`
	// Reboot state under the tenant's reboot policy (PatchRebootPolicy):
	// since when a restart has been pending (RFC 3339), how many times the
	// user put it off, and when a forced restart was scheduled (RFC 3339,
	// empty when none). Older agents leave them out.
	RebootPendingSince string `json:"reboot_pending_since,omitempty"`
	RebootDeferrals    int    `json:"reboot_deferrals,omitempty"`
	RebootForcedAt     string `json:"reboot_forced_at,omitempty"`
	// LenientTickets is true when this build accepts a ticket field it does
	// not know. Agents built from main omit it and reject those fields, so
	// the server must not send them.
	LenientTickets bool `json:"lenient_tickets,omitempty"`
	// NativeSources are the OS update sources this device's agent installs
	// native-source packages from (apt, dnf, yum, zypper, snap, flatpak,
	// windows_update, fwupd). Older agents omit it and are sent none.
	NativeSources []string `json:"native_sources,omitempty"`
	// NICs are this device's network interfaces, for Wake-on-LAN.
	NICs []PatchNIC `json:"nics,omitempty"`
	// Source is this device's latest measurement of the nearest download
	// source at its site.
	Source *PatchSourceMeasure `json:"source,omitempty"`
	// PrestageCapable is true when this agent takes prestage tickets
	// (download before approval). Older agents omit it and are sent none.
	PrestageCapable bool `json:"prestage_capable,omitempty"`
	// Prestaged reports the pre-downloads this device holds.
	Prestaged []PatchPrestageReport `json:"prestaged,omitempty"`
}

// Reboot modes of a PatchRebootPolicy.
const (
	// RebootModeNever: the device never restarts on its own.
	RebootModeNever = "never"
	// RebootModeWindow: it restarts in the maintenance window after a
	// countdown, without asking.
	RebootModeWindow = "window"
	// RebootModeDeferrable: the user is asked and may defer within the
	// limits; after them the restart is forced (in the window, if any).
	RebootModeDeferrable = "deferrable"
)

// PatchRebootPolicy is the tenant's rule for restarting after an update. It
// rides on the sync response rather than in the signed ticket because it is
// a tenant setting, not part of what an approver signed off, and a device
// that has never heard it simply follows each ticket's own reboot rule.
type PatchRebootPolicy struct {
	Mode string `json:"mode"`
	// MaxDeferrals and MaxDeferHours bound the user's deferrals; 0 is no
	// bound of that kind (the server refuses a deferrable policy with
	// neither).
	MaxDeferrals  int `json:"max_deferrals,omitempty"`
	MaxDeferHours int `json:"max_defer_hours,omitempty"`
	// DeferStepMinutes is how long one deferral lasts.
	DeferStepMinutes int `json:"defer_step_minutes,omitempty"`
	// WindowStart/WindowEnd is the UTC HH:MM maintenance window; empty is
	// none (a forced restart then happens as soon as it is due).
	WindowStart string `json:"window_start,omitempty"`
	WindowEnd   string `json:"window_end,omitempty"`
	// CountdownMinutes is the warning before a forced restart.
	CountdownMinutes int `json:"countdown_minutes,omitempty"`
}

// PatchSyncResponse tells the device what to do next.
type PatchSyncResponse struct {
	// Cancel lists deployments that are no longer active or whose package was
	// revoked: the device purges what it staged for them.
	Cancel []string `json:"cancel"`
	// Tickets are re-issued signed tickets (delivery policy changed).
	Tickets []SignedPatchTicket `json:"tickets"`
	// Reject maps a deployment id to why a report was ignored.
	Reject map[string]string `json:"reject,omitempty"`
	// KeyRotations are signed patch-key rotation documents with a sequence
	// above the request's KeyRotationSeq, in ascending order. The device
	// applies each only if a key it already pins signed it.
	KeyRotations []SignedPatchKeyRotation `json:"key_rotations,omitempty"`
	// KeyBootstrap carries the current patch signing keys, signed by the
	// tenant's bundle key, for a device that reported NoPatchKeys. The device
	// applies it only while it pins no patch key, and before KeyRotations.
	KeyBootstrap *SignedPatchKeyBootstrap `json:"key_bootstrap,omitempty"`
	// RebootPolicy is the tenant's reboot policy; absent when the tenant has
	// none, and the device then follows each ticket's own reboot rule.
	RebootPolicy *PatchRebootPolicy `json:"reboot_policy,omitempty"`
	// RestartRequested is true when an administrator requested a remote restart (G-56).
	RestartRequested bool `json:"restart_requested,omitempty"`
	// Blocked lists packages the device must refuse to install, even when it
	// already holds a signed ticket. Rollback is not refused.
	Blocked []string `json:"blocked,omitempty"`
	// Prestage are signed prestage tickets (operation "prestage") for
	// deployments still waiting for approval: download and hash-check the
	// payload now, install nothing.
	Prestage []SignedPatchTicket `json:"prestage,omitempty"`
	// DiscardPrestage lists deployments whose pre-downloaded payload the
	// device must delete (rejected, cancelled, superseded, or the device is
	// outside the approved scope). Only items still held under a prestage
	// ticket are removed.
	DiscardPrestage []string `json:"discard_prestage,omitempty"`
}

// ApprovalPolicyWire is what the approval policy travels as on every patch
// sync, so agents can surface the right "waiting for N approvals" UI.
type ApprovalPolicyWire struct {
	MinApprovers       int  `json:"min_approvers"`
	SeparationOfDuties bool `json:"separation_of_duties"`
	DeadlineLow        *int `json:"deadline_low_hours,omitempty"`
	DeadlineMedium     *int `json:"deadline_medium_hours,omitempty"`
	DeadlineHigh       *int `json:"deadline_high_hours,omitempty"`
	DeadlineCritical   *int `json:"deadline_critical_hours,omitempty"`
}
