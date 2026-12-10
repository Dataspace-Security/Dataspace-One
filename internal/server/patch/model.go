// Package patch is the Postgres-backed patch control plane: the absorbed
// offline-patcher domain, re-homed onto the host's multi-tenant store.
//
// Every tenant-scoped table (patch_bundles, patch_packages, patch_deployments,
// ...) carries forced per-tenant row-level security, so this package never
// writes a manual tenant predicate in a read: it runs inside db.InTenant and
// RLS supplies the filter. The one exception is a composite insert or foreign
// key that must set tenant_id explicitly. Cross-tenant and deployment-wide work
// (the singleton bundle-signing key) runs inside db.InSystem.
//
// The invariant the SQLite original relied on -- every state change writes its
// audit event in the same transaction -- is preserved here by folding onto the
// host's single per-tenant hash chain through store.DB.AppendAuditTx: there is
// one audit_log, not a second chain. See the audit-field mapping in audit().
//
// The .pmb bundle format and its signature/hash verification stay in
// internal/patch/manifest, and the immutable filesystem repository stays in
// internal/patch/repo; only persistence and multi-tenancy changed.
//
// Deferred to later phases (FEAT-004 and the agent phases 4/6): the agent
// check-in / inventory-reconciliation loop, maintenance windows, network
// limits, exceptions, acquisition, and MFA/auth. Where the offpatch code raised
// an alert row, the signal is folded into the audit Detail -- there is no alerts
// table in this phase.
package patch

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// Check is one intake validation result recorded on a bundle.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Bundle is one received .pmb file and what intake learned about it.
//
// ID is the uuid surrogate the host schema gives every row; BundleID is the
// business key from the signed manifest (unique per tenant). The two live side
// by side the way every host table pairs a uuid PK with a business key.
type Bundle struct {
	ID           uuid.UUID `json:"id"`
	BundleID     string    `json:"bundle_id"`
	Source       string    `json:"source"`
	Sequence     int64     `json:"sequence"`
	KeyID        string    `json:"key_id"`
	State        string    `json:"state"`
	Filename     string    `json:"filename"`
	FileSHA256   string    `json:"file_sha256"`
	FileSize     int64     `json:"file_size"`
	ReceivedAt   time.Time `json:"received_at"`
	PackageCount int       `json:"package_count"`
	Checks       []Check   `json:"checks"`
	Error        string    `json:"error"`
}

// Intake is everything the stateless intake stage learned about one received
// file before the stateful checks (replay, duplicate, catalog conflict) run in
// IngestBundle. Manifest nil means an earlier check already failed.
type Intake struct {
	Bundle        Bundle
	Manifest      *manifest.Manifest
	ManifestBytes []byte
	Signature     string
	// QuarantineDir holds payload/<base> for the packages this bundle carried.
	QuarantineDir string
	// QuarantineKeys maps a manifest file name ("payload/<base>") to the
	// tenant-confined quarantine object holding it (IntakeFile). A file with
	// no entry is recorded as the local path QuarantineDir/payload/<base>.
	QuarantineKeys map[string]string
	// Vendor maps a manifest file name to the vendor signature intake
	// verified. A package whose file has no entry is recorded "unverified":
	// the manifest's own vendor_signature claim is never stored.
	Vendor map[string]manifest.VendorSignature
	// Adapter names how the bundle arrived ("api", "dropdir"; default
	// "dropdir") and Actor who submitted it, for the bundle audit event.
	Adapter string
	Actor   string
}

// quarantineRef is what patch_packages.quarantine_path records for a file.
func (in Intake) quarantineRef(fileName string) string {
	if k, ok := in.QuarantineKeys[fileName]; ok {
		return k
	}
	return filepath.Join(in.QuarantineDir, "payload", filepath.Base(fileName))
}

// Package is one catalog entry in its lifecycle: quarantined -> approved |
// rejected | revoked | purged.
type Package struct {
	ID                uuid.UUID                `json:"id"`
	PackageID         string                   `json:"package_id"`
	BundleID          string                   `json:"bundle_id"`
	Title             string                   `json:"title"`
	Vendor            string                   `json:"vendor"`
	Kind              string                   `json:"kind"`
	Version           string                   `json:"version"`
	KB                string                   `json:"kb"`
	ProductCode       string                   `json:"product_code"`
	UpgradeCode       string                   `json:"upgrade_code,omitempty"`
	Severity          string                   `json:"severity"`
	ReleaseDate       string                   `json:"release_date"`
	Supersedes        []string                 `json:"supersedes"`
	Applicability     manifest.Applicability   `json:"applicability"`
	FileName          string                   `json:"file_name"`
	Size              int64                    `json:"size"`
	SHA256            string                   `json:"sha256"`
	SourceURL         string                   `json:"source_url"`
	VendorSignature   manifest.VendorSignature `json:"vendor_signature"`
	State             string                   `json:"state"`
	StateReason       string                   `json:"state_reason"`
	StateBy           string                   `json:"state_by"`
	StateAt           string                   `json:"state_at"`
	CreatedAt         string                   `json:"created_at"`
	QuarantinePath    string                   `json:"-"`
	PackageName       string                   `json:"package_name"`
	Prerequisites     []string                 `json:"prerequisites"`
	SupersededBy      string                   `json:"superseded_by"`
	ExpectedUBR       int                      `json:"expected_ubr,omitempty"`
	Exe               *manifest.ExeInstall     `json:"exe,omitempty"`
	Archive           *manifest.Archive        `json:"archive,omitempty"`
	Portable          *manifest.Portable       `json:"portable,omitempty"`
	Msix              *manifest.Msix           `json:"msix,omitempty"`
	Driver            *manifest.Driver         `json:"driver,omitempty"`
	Firmware          *manifest.Firmware       `json:"firmware,omitempty"`
	Feature           *manifest.FeatureUpgrade `json:"feature,omitempty"`
	Native            *manifest.Native         `json:"native,omitempty"`
	Repair            *manifest.AppRepair      `json:"repair,omitempty"`
	Approvals         []Approval               `json:"approvals"`
	ApprovalsRequired int                      `json:"approvals_required"`
	// RollbackUnsupported says why a rollback deployment is impossible ("" =
	// supported); see verify.go.
	RollbackUnsupported string `json:"rollback_unsupported"`
	// Classification is security, critical, feature, driver or third_party:
	// the operator's setting when there is one (ClassificationSet), else
	// derived from what the package is (classify.go).
	Classification    string `json:"classification"`
	ClassificationSet bool   `json:"classification_set"`
	// The patch record (PRD 6; manifest/record.go). CVEs are the ones the
	// signed manifest names (operator-recorded and title CVEs are added on
	// the Patches page). Reboot is none, may, always or unknown. Recovery is
	// how the package is undone; RecoveryDeclared says whether the signed
	// manifest stated it (schema 2) or the server described what the agent
	// can do for the kind (schema 1). Rule 6: the console shows both before
	// approval and never presents an undeclared recovery as a promise.
	CVEs             []string          `json:"cves"`
	Reboot           string            `json:"reboot"`
	Recovery         manifest.Recovery `json:"recovery"`
	RecoveryDeclared bool              `json:"recovery_declared"`
}

// Approval is one person's recorded approval of a package or deployment.
type Approval struct {
	By     string `json:"by"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// Ring is one stage of a staged rollout: the device groups it covers.
type Ring struct {
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// HealthCheck is a fixed, non-executable post-install check (the agent offers
// no remote execution).
type HealthCheck struct {
	Type string `json:"type"` // service_running | tcp_listening | process_running | http_ok | db_connect (protocol/healthcheck.go)
	Name string `json:"name"` // service, port, process, local URL or database address
}

// NewDeployment is the operator's request to roll a package out.
type NewDeployment struct {
	PackageID     string        `json:"package_id"`
	Name          string        `json:"name"`
	Rings         []Ring        `json:"rings"`
	MaxFailurePct int           `json:"max_failure_pct"`
	MaxRetries    int           `json:"max_retries"`
	WindowStart   string        `json:"window_start"`
	WindowEnd     string        `json:"window_end"`
	WindowDays    []string      `json:"window_days,omitempty"`
	WindowTZ      string        `json:"window_timezone,omitempty"`
	Emergency     bool          `json:"emergency"`
	Justification string        `json:"justification"`
	Deadline      string        `json:"deadline"`
	MaxConcurrent int           `json:"max_concurrent"`
	RebootPolicy  string        `json:"reboot_policy"`
	IgnoreWindows bool          `json:"ignore_windows"`
	HealthChecks  []HealthCheck `json:"health_checks"`
	Operation     string        `json:"operation"`
	AutoAdvance   bool          `json:"auto_advance"`
	KeepAppsOpen  bool          `json:"keep_apps_open"`
	// Two-phase delivery policy. AdminOnly: end users cannot defer or trigger,
	// only an administrator installs. BandwidthKbps caps the download (0 = no
	// cap). DeferStepMinutes is the longest a user may postpone one time
	// (default 240).
	AdminOnly        bool `json:"admin_only"`
	BandwidthKbps    int  `json:"bandwidth_kbps"`
	DeferStepMinutes int  `json:"defer_step_minutes"`
	// Promotion through the rings (fleetrings.go). RingMode "fleet" replaces
	// Rings with the fleet's own rings (pilot .. general), the ones policy
	// bundles and agent updates travel. Speed (standard, cautious,
	// emergency) sets SoakMinutes, AutoAdvance and AutoRingLimit when they
	// are not given; MinSuccessPct is the share of a ring that must have
	// installed (verified) before it widens.
	RingMode      string `json:"ring_mode"`
	Speed         string `json:"speed"`
	SoakMinutes   int    `json:"soak_minutes"`
	MinSuccessPct int    `json:"min_success_pct"`
	// AutoRingLimit is the last ring index the promoter widens to on its
	// own; beyond it a person advances. Nil means every ring.
	AutoRingLimit *int `json:"auto_ring_limit,omitempty"`
	// PrerequisiteDeploymentID is an optional deployment that must reach a
	// terminal state before this one may activate.
	PrerequisiteDeploymentID string `json:"prerequisite_deployment_id,omitempty"`
	// PreScriptID and PostScriptID name single scripts from the script
	// library to run before and after the installer on each device
	// (prepost.go). The version current when the deployment is created is
	// pinned; ScriptTimeoutSeconds (0: the script's own) bounds each run.
	PreScriptID          *uuid.UUID `json:"pre_script_id,omitempty"`
	PostScriptID         *uuid.UUID `json:"post_script_id,omitempty"`
	ScriptTimeoutSeconds int        `json:"script_timeout_seconds,omitempty"`
	PreScriptVersion     int        `json:"pre_script_version,omitempty"`
	PostScriptVersion    int        `json:"post_script_version,omitempty"`
	// PreDownload: while the deployment waits for approval, each device in
	// its requested scope downloads the payload ahead of time (prestage.go);
	// nothing installs before approval. Nil on create takes the tenant
	// default (on unless the tenant turned it off); always set on read.
	PreDownload *bool `json:"pre_download,omitempty"`
}

// Deployment is a staged rollout and its lifecycle state.
type Deployment struct {
	NewDeployment
	ID                uuid.UUID      `json:"id"`
	DeploymentID      string         `json:"deployment_id"`
	State             string         `json:"state"`
	CurrentRing       int            `json:"current_ring"`
	StateReason       string         `json:"state_reason"`
	CreatedBy         string         `json:"created_by"`
	CreatedAt         string         `json:"created_at"`
	UpdatedAt         string         `json:"updated_at"`
	Counts            map[string]int `json:"counts"`
	Approvals         []Approval     `json:"approvals"`
	ApprovalsRequired int            `json:"approvals_required"`
	RejectedBy        string         `json:"rejected_by"`
	RejectedAt        string         `json:"rejected_at"`
	ActivatedAt       string         `json:"activated_at"`
	ScopeEndpoints    int            `json:"scope_endpoints"`
	ScopeExcluded     int            `json:"scope_excluded"`
	// PrestageDownloaded of PrestageTotal devices have downloaded the payload
	// while the deployment waits for approval (prestage.go). Zero otherwise.
	PrestageDownloaded int `json:"prestage_downloaded"`
	PrestageTotal      int `json:"prestage_total"`
	// PolicyRev rises when the delivery policy changes; a device holding an
	// older ticket is re-issued one on its next sync.
	PolicyRev int `json:"policy_rev"`
	// RingEnteredAt is when the current ring started (soak is measured from
	// it). Source says what created the deployment: manual, rule (an
	// auto-approve rule, RuleID) or expedite (a KEV patch sent now).
	RingEnteredAt string     `json:"ring_entered_at"`
	Source        string     `json:"source"`
	RuleID        *uuid.UUID `json:"rule_id,omitempty"`
	// Promotion is the promoter's reading of the current ring; filled on
	// reads of an active deployment with a soak or success gate.
	Promotion *Promotion `json:"promotion,omitempty"`
	// Methods is how the package on this deployment is found, installed,
	// checked and recovered. Filled on read from the catalogue row.
	Methods *CatalogueMethods `json:"methods,omitempty"`
	// RebootWarning says when the package's reboot requirement and the
	// reboot policy do not fit (deployments.go rebootWarning); "" when they do.
	RebootWarning string `json:"reboot_warning,omitempty"`

	// preScript and postScript are the pinned scripts loaded for a ticket
	// (prepost.go); never stored or sent to the console.
	preScript, postScript *protocol.PatchScript
}

// Target is one endpoint's state within a deployment.
type Target struct {
	DeploymentID    string `json:"deployment_id"`
	DeploymentState string `json:"deployment_state"`
	PackageID       string `json:"package_id"`
	EndpointID      string `json:"endpoint_id"`
	Hostname        string `json:"hostname"`
	Ring            int    `json:"ring"`
	State           string `json:"state"`
	Attempts        int    `json:"attempts"`
	Detail          string `json:"detail"`
	ExitCode        int    `json:"exit_code"`
	UpdatedAt       string `json:"updated_at"`
	Health          string `json:"health"`
	HealthDetail    string `json:"health_detail"`
	Operation       string `json:"operation"`
	Evidence        string `json:"evidence,omitempty"`
	// Two-phase delivery fields.
	AssignedAt    string `json:"assigned_at"`
	StagedAt      string `json:"staged_at"`
	DeferredUntil string `json:"deferred_until"`
	DeferCount    int    `json:"defer_count"`
	Trigger       string `json:"trigger"`
	TriggerBy     string `json:"trigger_by"`
	BytesDone     int64  `json:"bytes_done"`
	BytesTotal    int64  `json:"bytes_total"`
	// Deadline is the deployment's install deadline (RFC 3339, "" = none).
	Deadline string `json:"deadline"`
	// Overdue: the deadline has passed and the package is not installed yet.
	Overdue bool `json:"overdue"`
}

// Endpoint is a managed machine, as the patch domain knows it. Only the fields
// the control-plane engine and verification need are modelled here; the full
// agent-reported surface (hardware, reboot override, certificate serials) is
// deferred to the agent phases.
type Endpoint struct {
	ID           uuid.UUID       `json:"id"`
	EndpointID   string          `json:"endpoint_id"`
	Hostname     string          `json:"hostname"`
	OS           string          `json:"os"`
	OSVersion    string          `json:"os_version"`
	Build        int             `json:"build"`
	Arch         string          `json:"arch"`
	Groups       []string        `json:"groups"`
	Site         string          `json:"site"`
	Edition      string          `json:"edition"`
	AgentVersion string          `json:"agent_version"`
	InventoryAt  string          `json:"inventory_at"`
	RetiredAt    string          `json:"retired_at"`
	Inventory    []InventoryItem `json:"inventory"`
	// FleetRing is the device's rollout ring (devices.rollout_ring: 0 pilot
	// .. 4 general), -1 when the endpoint is not backed by a device. It
	// makes the endpoint a member of the "ring:<name>" group (fleetrings.go).
	FleetRing int `json:"fleet_ring"`
	// Server is true when the device is tagged server (device_remote_tags).
	// That tag is the membership of a server-ring deployment.
	Server bool `json:"server"`
	// Reboot state as the device last reported it.
	RebootPending      bool   `json:"reboot_pending"`
	RebootPendingSince string `json:"reboot_pending_since,omitempty"`
	RebootDeferrals    int    `json:"reboot_deferrals"`
	RebootForcedAt     string `json:"reboot_forced_at,omitempty"`
	LastSeen           string `json:"last_seen"`
	// NativeSources are the OS update sources the device's agent installs
	// native-source packages from (0510); empty for older agents.
	NativeSources []string `json:"native_sources,omitempty"`
	// Criticality is the operator's asset criticality (low, medium, high,
	// critical, or "" when not set), an input to the priority score.
	Criticality string `json:"criticality,omitempty"`
}

// InventoryItem is one line of an endpoint's reported inventory, used by
// verification-by-evidence (verify.go).
type InventoryItem struct {
	Kind        string `json:"kind"` // kb | product | appx | agent | pkg | app
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Source      string `json:"source,omitempty"`
	Scope       string `json:"scope,omitempty"` // "user" for a per-user install
	Hidden      bool   `json:"hidden,omitempty"`
	View        string `json:"view,omitempty"` // "64" | "32" registry view
	Provisioned string `json:"provisioned,omitempty"`
	// UpgradeCode is the MSI UpgradeCode when the agent could read it.
	// Older agents omit it. Matching uses it only together with the package's
	// own UpgradeCode, so a missing field never changes a decision.
	UpgradeCode string `json:"upgrade_code,omitempty"`
	// Ref is the source's own id: a Windows Update update id, a snap
	// revision, a flatpak commit. Older agents omit it.
	Ref string `json:"ref,omitempty"`
	// MAC and Serial identify a Hyper-V guest (kind hyperv_vm): its first
	// network adapter's address and its BIOS serial, which is what the
	// guest itself reports, so the VM can be matched to its own device.
	MAC    string `json:"mac,omitempty"`
	Serial string `json:"serial,omitempty"`
}

// mustJSON marshals v or panics; the inputs are always marshalable store
// payloads (slices, maps, structs), so a failure here is a programmer error.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// nonNil returns an empty slice for nil, so a jsonb column stores [] not null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
