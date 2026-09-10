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
}

type DeviceGroup struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Name     string
}

type Device struct {
	ID            uuid.UUID
	TenantID      uuid.UUID
	DeviceGroupID *uuid.UUID
	MachineID     string
	Hostname      string
	OS            string
	OSVersion     string
	AgentVersion  string
	Mode          string // monitor | enforce
	BundleVersion int64
	EnrolledAt    time.Time
	LastSeenAt    *time.Time
}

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
}

// PolicyVersion is one immutable revision of a policy's rule.
type PolicyVersion struct {
	Version   int             `json:"version"`
	Document  json.RawMessage `json:"document"`
	CreatedAt time.Time       `json:"created_at"`
	CreatedBy *uuid.UUID      `json:"created_by,omitempty"`
}
