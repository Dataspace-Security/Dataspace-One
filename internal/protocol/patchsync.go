package protocol

import "time"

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
	// the object.
	PatchGrantStream = "stream"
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
}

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
}

// PatchTargetReport is the device's report on one assignment.
type PatchTargetReport struct {
	DeploymentID  string `json:"deployment_id"`
	PackageID     string `json:"package_id"`
	State         string `json:"state"`
	Detail        string `json:"detail,omitempty"`
	ExitCode      int    `json:"exit_code,omitempty"`
	DeferredUntil string `json:"deferred_until,omitempty"` // RFC3339
	DeferCount    int    `json:"defer_count,omitempty"`
	Trigger       string `json:"trigger,omitempty"` // user | deadline | admin | window
	BytesDone     int64  `json:"bytes_done,omitempty"`
	BytesTotal    int64  `json:"bytes_total,omitempty"`
	TicketID      string `json:"ticket_id,omitempty"`
}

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
}
