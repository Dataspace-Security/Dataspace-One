package store

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type Tenant struct {
	ID        uuid.UUID
	Slug      string
	Name      string
	Edition   string // saas | private
	CreatedAt time.Time
}

type User struct {
	ID              uuid.UUID
	TenantID        uuid.UUID
	Email           string
	DisplayName     string
	Role            string // owner | admin | analyst | auditor
	MayViewEvidence bool
	Disabled        bool
	// IsServiceAccount marks a machine identity minted for a script or
	// integration -- see service_accounts.go. Never set by CreateUser; only
	// CreateServiceAccount produces one.
	IsServiceAccount bool
}

type DeviceGroup struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	Name      string
	CreatedAt time.Time
	// Kind is static or dynamic (0571); a dynamic group has a Rule
	// (dyngroups.Rule) and a Priority (lower wins when a device matches
	// several).
	Kind        string          `json:"kind"`
	Rule        json.RawMessage `json:"rule,omitempty"`
	Priority    int             `json:"priority"`
	EvaluatedAt *time.Time      `json:"evaluated_at,omitempty"`
	// Members is the number of live devices in the group.
	Members int `json:"member_count"`
}

type Device struct {
	ID            uuid.UUID
	TenantID      uuid.UUID
	DeviceGroupID *uuid.UUID
	// Instance (0408): "", "vdi" or "cloud"; the VDI pool; whether the
	// desktop is reset each session. Set at enrolment.
	InstanceKind  string
	InstancePool  string
	NonPersistent bool
	MachineID     string
	Hostname      string
	OS            string
	OSVersion     string
	AgentVersion  string
	Mode          string // monitor | enforce
	BundleVersion int64
	// RolloutRing is the staged-rollout ring this device sits in, derived from
	// the device id unless an operator pinned it there.
	RolloutRing int16
	RingPinned  bool
	EnrolledAt  time.Time
	LastSeenAt  *time.Time
	// ExtensionOK is whether the browser extension was reporting at the last
	// heartbeat. False on a device that has never said otherwise, which is the
	// honest default: the web channel is the one a user can switch off.
	ExtensionOK bool

	// ContentVersion is the detector content pack this device reported running,
	// 0 for the built-in set, and ContentRejected says it was handed one and
	// refused it. The second is the alarming one: an endpoint refusing a pack is
	// a corrupt file on one machine and a tampered distribution path across many.
	ContentVersion  int
	ContentRejected bool

	// ShimHealthy is whether this device reported the kernel enforcement shim
	// attached. Meaningless without Mode: a monitor-mode agent has no driver and
	// correctly reports false. Mode enforce with this false is the case that
	// matters -- a device the console shows as enforcing that blocks nothing.
	ShimHealthy bool

	// The spool: undelivered events held on disk, and events already discarded
	// because it was full.
	//
	// SpoolDepth and SpoolBytes are a snapshot and describe a risk -- a device
	// that cannot reach us is accumulating, and past the cap it starts throwing
	// things away. EventsDropped is not a risk, it is an outcome: that many
	// events are gone and no retry will bring them back. It is monotonic per
	// device, so a reader wants its rate rather than its value.
	//
	// Critical verdicts are never discarded, so a non-zero count means telemetry
	// went missing rather than enforcement records. The "who copied what"
	// history still has a hole in it.
	SpoolDepth    int
	SpoolBytes    int64
	EventsDropped int64

	// InsecureTransport is set when this endpoint is not verifying the control
	// plane's certificate. Its events go to whoever answers, and whoever answers
	// can disable its enforcement while this console shows it enforcing.
	InsecureTransport bool

	// UserMode is set when the agent was installed for one user without
	// administrator rights: it runs only while they are signed in, sees only
	// their files, and they can stop it. See 0091_device_user_mode.sql.
	UserMode bool

	// RetiredAt is set when a machine has been taken out of service: its
	// certificates are revoked and its machine id will not enroll again. Kept as
	// a row rather than deleted, because the events and incidents it produced
	// are still the tenant's history and still need a device to point at.
	RetiredAt        *time.Time
	RetirementReason string
	RetiredBy        *uuid.UUID
	// RetiredByEmail is resolved from RetiredBy the same way Incident's own
	// AssignedEmail/ResolvedEmail are: a raw id answers nothing on its own, and
	// "who retired that laptop" is asked under pressure, not looked up in the
	// users table by hand. Empty when RetiredBy is nil, or when the account
	// that retired the device has since been deleted -- the retirement itself
	// still happened and stays on the row; only the name of who did it is gone.
	RetiredByEmail string

	// UninstalledAt is the uninstall tombstone (0122): when the control plane
	// received this device's report that its agent was uninstalled with a
	// valid uninstall code. Set, the device's silence since is deliberate; nil
	// with a stale LastSeenAt, it went quiet on its own. A heartbeat more than
	// UninstallTombstoneGrace after it, or a re-enrolment, clears it.
	UninstalledAt *time.Time

	// The device's place in the tenant structure (0533): business unit,
	// department and location, each nil when unassigned.
	BusinessUnitID *uuid.UUID
	DepartmentID   *uuid.UUID
	LocationID     *uuid.UUID
}

// Retired reports whether the device has been taken out of service.
func (d Device) Retired() bool { return d.RetiredAt != nil }

type Policy struct {
	ID             uuid.UUID
	TenantID       uuid.UUID
	Name           string
	Enabled        bool
	Severity       string
	EvalOrder      int
	CurrentVersion int
}

// AuditEntry is one row of the hash-chained audit log.
type AuditEntry struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	Seq        int64
	OccurredAt time.Time
	ActorID    *uuid.UUID
	ActorEmail string
	Action     string
	TargetType string
	TargetID   string
	Detail     json.RawMessage
	PrevHash   []byte
	RowHash    []byte

	// GC2 enrichment. Covered by the hash only when HashVersion is 2; rows
	// written before 0210 are version 1 and hash exactly the fields above.
	// AppendAuditTx fills ActorRole, IP and UserAgent from the request's
	// AuditContext when the caller leaves them empty, derives Result from
	// the action name when it is empty, and classifies Sensitive itself.
	HashVersion int16
	ActorRole   string
	IP          string
	UserAgent   string
	// Result is "success", "denied" or "failed".
	Result    string
	Sensitive bool
	// Before and After are the changed state, as JSON objects, when the
	// writer recorded them. Never event content.
	Before json.RawMessage
	After  json.RawMessage
}

// PolicyVersion is one immutable revision of a policy's rule.
type PolicyVersion struct {
	Version   int             `json:"version"`
	Document  json.RawMessage `json:"document"`
	CreatedAt time.Time       `json:"created_at"`
	CreatedBy *uuid.UUID      `json:"created_by,omitempty"`
	// Discarded is a draft version a person discarded (0180); it never
	// reached a device as this policy's current rule after that.
	Discarded bool `json:"discarded,omitempty"`
	// CreatedByEmail is the author's email when the author is still known.
	CreatedByEmail string `json:"created_by_email,omitempty"`
}
