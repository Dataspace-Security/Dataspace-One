package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Approval workflow engine storage (0520). The rules live in
// internal/server/approvalflow; this file is rows and nothing else. The *Tx
// functions run inside a tenant transaction the caller holds, so a step,
// its event and its audit row commit together.

// ErrApprovalFlowNotFound is a request that does not exist in the tenant.
var ErrApprovalFlowNotFound = errors.New("store: approval request not found")

// ErrFlowUserNotFound is a member id that is not in the tenant.
var ErrFlowUserNotFound = errors.New("store: no such member")

// Approval-flow statuses (the CHECK in 0520).
const (
	FlowPending           = "pending"
	FlowApproved          = "approved"
	FlowRejected          = "rejected"
	FlowCancelled         = "cancelled"
	FlowExpired           = "expired"
	FlowEmergencyApproved = "emergency_approved"
)

// Approval-flow sources.
const (
	FlowSourceNative     = "native"
	FlowSourceChange     = "change_approval"
	FlowSourceEndpoint   = "endpoint_request"
	FlowSourceAutomation = "automation"
)

// ApprovalPolicyRow is one saved policy.
type ApprovalPolicyRow struct {
	RequestType string          `json:"request_type"`
	Version     int             `json:"version"`
	Definition  json.RawMessage `json:"definition"`
	UpdatedBy   *uuid.UUID      `json:"updated_by,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// ApprovalPolicyTx reads the saved policy for a type; found is false when
// the workspace never saved one (the default applies).
func ApprovalPolicyTx(ctx context.Context, tx pgx.Tx, requestType string) (ApprovalPolicyRow, bool, error) {
	var (
		row ApprovalPolicyRow
		def string
	)
	err := tx.QueryRow(ctx, `
		select request_type, version, definition::text, updated_by, updated_at
		from approval_policies where request_type = $1`, requestType).
		Scan(&row.RequestType, &row.Version, &def, &row.UpdatedBy, &row.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalPolicyRow{}, false, nil
	}
	if err != nil {
		return ApprovalPolicyRow{}, false, err
	}
	row.Definition = json.RawMessage(def)
	return row, true, nil
}

// ListApprovalPolicies returns every saved policy of a tenant.
func (db *DB) ListApprovalPolicies(ctx context.Context, tenantID uuid.UUID) ([]ApprovalPolicyRow, error) {
	out := []ApprovalPolicyRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select request_type, version, definition::text, updated_by, updated_at
			from approval_policies order by request_type`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				r   ApprovalPolicyRow
				def string
			)
			if err := rows.Scan(&r.RequestType, &r.Version, &def, &r.UpdatedBy, &r.UpdatedAt); err != nil {
				return err
			}
			r.Definition = json.RawMessage(def)
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list approval policies: %w", err)
	}
	return out, nil
}

// PutApprovalPolicy saves a new version of a type's policy, keeps it in the
// version history and writes the audit row, all in one transaction. It
// returns the new version number.
func (db *DB) PutApprovalPolicy(ctx context.Context, tenantID uuid.UUID, requestType string, def json.RawMessage, by uuid.UUID, audit AuditEntry) (int, error) {
	var version int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The next version follows the history, not the live row, so a
		// policy deleted (back to default) and saved again does not reuse a
		// version number.
		if err := tx.QueryRow(ctx, `
			select coalesce(max(version), 0) + 1 from approval_policy_versions where request_type = $1`,
			requestType).Scan(&version); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into approval_policies (tenant_id, request_type, version, definition, updated_by, updated_at)
			values ($1, $2, $3, $4::jsonb, $5, now())
			on conflict (tenant_id, request_type) do update
			set version = excluded.version, definition = excluded.definition,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, requestType, version, string(def), by); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into approval_policy_versions (tenant_id, request_type, version, definition, created_by)
			values ($1, $2, $3, $4::jsonb, $5)`, tenantID, requestType, version, string(def), by); err != nil {
			return err
		}
		audit.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: put approval policy: %w", err)
	}
	return version, nil
}

// DeleteApprovalPolicy puts a type back on the default policy. The version
// history keeps what was in force before.
func (db *DB) DeleteApprovalPolicy(ctx context.Context, tenantID uuid.UUID, requestType string, audit AuditEntry) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from approval_policies where request_type = $1`, requestType); err != nil {
			return err
		}
		audit.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
}

// ApprovalFlowRequest is one request in the engine.
type ApprovalFlowRequest struct {
	TenantID         uuid.UUID       `json:"-"`
	ID               uuid.UUID       `json:"id"`
	RequestType      string          `json:"request_type"`
	Title            string          `json:"title"`
	Detail           json.RawMessage `json:"detail"`
	Reason           string          `json:"reason"`
	RequestedBy      *uuid.UUID      `json:"requested_by,omitempty"`
	RequestedByEmail string          `json:"requested_by_email,omitempty"`
	RequesterLabel   string          `json:"requester_label,omitempty"`
	RequestedAt      time.Time       `json:"requested_at"`
	Status           string          `json:"status"`
	Policy           json.RawMessage `json:"policy"`
	PolicyVersion    int             `json:"policy_version"`
	CurrentStage     int             `json:"current_stage"`
	StageEnteredAt   time.Time       `json:"stage_entered_at"`
	LastReminderAt   *time.Time      `json:"last_reminder_at,omitempty"`
	EscalatedStage   int             `json:"escalated_stage"`
	SourceKind       string          `json:"source_kind"`
	SourceID         *uuid.UUID      `json:"source_id,omitempty"`
	ExcludedDeciders []uuid.UUID     `json:"-"`
	RiskLevel        string          `json:"risk_level,omitempty"`
	RecoveryPlan     string          `json:"recovery_plan,omitempty"`
	Version          int             `json:"version"`
	PreviousID       *uuid.UUID      `json:"previous_id,omitempty"`
	RootID           uuid.UUID       `json:"root_id"`
	DecidedBy        *uuid.UUID      `json:"decided_by,omitempty"`
	DecidedByEmail   string          `json:"decided_by_email,omitempty"`
	DecidedAt        *time.Time      `json:"decided_at,omitempty"`
	RejectionReason  string          `json:"rejection_reason,omitempty"`
	EmergencyBy      *uuid.UUID      `json:"emergency_by,omitempty"`
	EmergencyAt      *time.Time      `json:"emergency_at,omitempty"`
	EmergencyReason  string          `json:"emergency_reason,omitempty"`
	ExpiresAt        *time.Time      `json:"expires_at,omitempty"`
}

const flowCols = `r.tenant_id, r.id, r.request_type, r.title, r.detail::text, r.reason, r.requested_by,
	coalesce(ru.email, ''), r.requester_label, r.requested_at, r.status, r.policy::text, r.policy_version,
	r.current_stage, r.stage_entered_at, r.last_reminder_at, r.escalated_stage, r.source_kind, r.source_id,
	r.excluded_deciders, r.risk_level, r.recovery_plan, r.version, r.previous_id, r.root_id,
	r.decided_by, coalesce(du.email, ''), r.decided_at, r.rejection_reason,
	r.emergency_by, r.emergency_at, r.emergency_reason, r.expires_at`

const flowFrom = `from approval_flow_requests r
	left join users ru on ru.tenant_id = r.tenant_id and ru.id = r.requested_by
	left join users du on du.tenant_id = r.tenant_id and du.id = r.decided_by`

func scanFlow(row pgx.Row) (ApprovalFlowRequest, error) {
	var (
		r              ApprovalFlowRequest
		detail, policy string
	)
	err := row.Scan(&r.TenantID, &r.ID, &r.RequestType, &r.Title, &detail, &r.Reason, &r.RequestedBy,
		&r.RequestedByEmail, &r.RequesterLabel, &r.RequestedAt, &r.Status, &policy, &r.PolicyVersion,
		&r.CurrentStage, &r.StageEnteredAt, &r.LastReminderAt, &r.EscalatedStage, &r.SourceKind, &r.SourceID,
		&r.ExcludedDeciders, &r.RiskLevel, &r.RecoveryPlan, &r.Version, &r.PreviousID, &r.RootID,
		&r.DecidedBy, &r.DecidedByEmail, &r.DecidedAt, &r.RejectionReason,
		&r.EmergencyBy, &r.EmergencyAt, &r.EmergencyReason, &r.ExpiresAt)
	if err != nil {
		return ApprovalFlowRequest{}, err
	}
	r.Detail, r.Policy = json.RawMessage(detail), json.RawMessage(policy)
	return r, nil
}

// InsertApprovalFlowTx stores a new request.
func InsertApprovalFlowTx(ctx context.Context, tx pgx.Tx, r ApprovalFlowRequest) error {
	if len(r.Detail) == 0 {
		r.Detail = json.RawMessage(`{}`)
	}
	if r.ExcludedDeciders == nil {
		r.ExcludedDeciders = []uuid.UUID{}
	}
	_, err := tx.Exec(ctx, `
		insert into approval_flow_requests
			(tenant_id, id, request_type, title, detail, reason, requested_by, requester_label,
			 requested_at, status, policy, policy_version, current_stage, stage_entered_at,
			 source_kind, source_id, excluded_deciders, risk_level, recovery_plan,
			 version, previous_id, root_id, expires_at)
		values ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11::jsonb, $12, $13, $14,
			$15, $16, $17, $18, $19, $20, $21, $22, $23)`,
		r.TenantID, r.ID, r.RequestType, r.Title, string(r.Detail), r.Reason, r.RequestedBy, r.RequesterLabel,
		r.RequestedAt, r.Status, string(r.Policy), r.PolicyVersion, r.CurrentStage, r.StageEnteredAt,
		r.SourceKind, r.SourceID, r.ExcludedDeciders, r.RiskLevel, r.RecoveryPlan,
		r.Version, r.PreviousID, r.RootID, r.ExpiresAt)
	return err
}

// LockApprovalFlowTx reads one request FOR UPDATE, so two deciders serialise.
func LockApprovalFlowTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (ApprovalFlowRequest, error) {
	r, err := scanFlow(tx.QueryRow(ctx, `select `+flowCols+` `+flowFrom+` where r.id = $1 for update of r`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalFlowRequest{}, ErrApprovalFlowNotFound
	}
	return r, err
}

// LockApprovalFlowBySourceTx reads the engine row of a source flow's row FOR
// UPDATE; found is false when there is none.
func LockApprovalFlowBySourceTx(ctx context.Context, tx pgx.Tx, kind string, sourceID uuid.UUID) (ApprovalFlowRequest, bool, error) {
	r, err := scanFlow(tx.QueryRow(ctx, `select `+flowCols+` `+flowFrom+`
		where r.source_kind = $1 and r.source_id = $2 for update of r`, kind, sourceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalFlowRequest{}, false, nil
	}
	if err != nil {
		return ApprovalFlowRequest{}, false, err
	}
	return r, true, nil
}

// UpdateApprovalFlowTx writes the mutable part of a request back.
func UpdateApprovalFlowTx(ctx context.Context, tx pgx.Tx, r ApprovalFlowRequest) error {
	_, err := tx.Exec(ctx, `
		update approval_flow_requests
		set status = $2, current_stage = $3, stage_entered_at = $4, last_reminder_at = $5,
		    escalated_stage = $6, decided_by = $7, decided_at = $8, rejection_reason = $9,
		    emergency_by = $10, emergency_at = $11, emergency_reason = $12, expires_at = $13
		where id = $1`,
		r.ID, r.Status, r.CurrentStage, r.StageEnteredAt, r.LastReminderAt,
		r.EscalatedStage, r.DecidedBy, r.DecidedAt, r.RejectionReason,
		r.EmergencyBy, r.EmergencyAt, r.EmergencyReason, r.ExpiresAt)
	return err
}

// ApprovalFlowEvent is one step of a request's history.
type ApprovalFlowEvent struct {
	ID         uuid.UUID       `json:"id"`
	RequestID  uuid.UUID       `json:"request_id"`
	At         time.Time       `json:"at"`
	Kind       string          `json:"kind"`
	Stage      int             `json:"stage"`
	ActorID    *uuid.UUID      `json:"actor_id,omitempty"`
	ActorEmail string          `json:"actor_email,omitempty"`
	Note       string          `json:"note,omitempty"`
	Detail     json.RawMessage `json:"detail,omitempty"`
}

// InsertApprovalFlowEventTx appends to a request's history.
func InsertApprovalFlowEventTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, e ApprovalFlowEvent) error {
	if e.ID == uuid.Nil {
		e.ID = NewID()
	}
	if len(e.Detail) == 0 {
		e.Detail = json.RawMessage(`{}`)
	}
	_, err := tx.Exec(ctx, `
		insert into approval_flow_events (tenant_id, id, request_id, at, kind, stage, actor_id, actor_email, note, detail)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
		tenantID, e.ID, e.RequestID, e.At, e.Kind, e.Stage, e.ActorID, e.ActorEmail, e.Note, string(e.Detail))
	return err
}

// ApprovalFlowEventsTx is a request's history, oldest first.
func ApprovalFlowEventsTx(ctx context.Context, tx pgx.Tx, requestID uuid.UUID) ([]ApprovalFlowEvent, error) {
	rows, err := tx.Query(ctx, `
		select id, request_id, at, kind, stage, actor_id, actor_email, note, detail::text
		from approval_flow_events where request_id = $1 order by at, id`, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApprovalFlowEvent{}
	for rows.Next() {
		var (
			e      ApprovalFlowEvent
			detail string
		)
		if err := rows.Scan(&e.ID, &e.RequestID, &e.At, &e.Kind, &e.Stage, &e.ActorID, &e.ActorEmail, &e.Note, &detail); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetApprovalFlowTx reads one request without locking it.
func GetApprovalFlowTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (ApprovalFlowRequest, error) {
	r, err := scanFlow(tx.QueryRow(ctx, `select `+flowCols+` `+flowFrom+` where r.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalFlowRequest{}, ErrApprovalFlowNotFound
	}
	return r, err
}

// ApprovalFlowChainTx is every version of a request (same root), oldest first.
func ApprovalFlowChainTx(ctx context.Context, tx pgx.Tx, rootID uuid.UUID) ([]ApprovalFlowRequest, error) {
	rows, err := tx.Query(ctx, `select `+flowCols+` `+flowFrom+` where r.root_id = $1 order by r.version`, rootID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApprovalFlowRequest{}
	for rows.Next() {
		r, err := scanFlow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListApprovalFlows lists requests newest first: status "" for all, and
// requestType "" for every type.
func (db *DB) ListApprovalFlows(ctx context.Context, tenantID uuid.UUID, status, requestType string, limit int) ([]ApprovalFlowRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []ApprovalFlowRequest{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+flowCols+` `+flowFrom+`
			where ($1::text = '' or r.status = $1) and ($2::text = '' or r.request_type = $2)
			order by r.requested_at desc limit $3`, status, requestType, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanFlow(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list approval requests: %w", err)
	}
	return out, nil
}

// PendingApprovalFlowRef names one pending request for the SLA sweep.
type PendingApprovalFlowRef struct {
	TenantID uuid.UUID
	ID       uuid.UUID
}

// PendingApprovalFlows lists pending requests across every tenant, oldest
// stage first, for the SLA and expiry sweep (system context: it reads ids
// only; each is then handled inside its own tenant).
func (db *DB) PendingApprovalFlows(ctx context.Context, limit int) ([]PendingApprovalFlowRef, error) {
	if limit <= 0 {
		limit = 500
	}
	var out []PendingApprovalFlowRef
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, id from approval_flow_requests
			where status = 'pending' order by stage_entered_at limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r PendingApprovalFlowRef
			if err := rows.Scan(&r.TenantID, &r.ID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// FlowPerson is a user as the approval engine needs them.
type FlowPerson struct {
	UserID           uuid.UUID
	Email            string
	Role             string
	Department       string
	Groups           []string
	IsServiceAccount bool
	Disabled         bool
}

// FlowPersonTx reads one user with their department and SCIM groups (by
// lower-cased display name and id).
func FlowPersonTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (FlowPerson, error) {
	p := FlowPerson{UserID: userID}
	err := tx.QueryRow(ctx, `
		select u.email, u.role, coalesce(o.name, u.department, ''), u.is_service_account, u.disabled
		from users u
		left join org_units o on o.tenant_id = u.tenant_id and o.id = u.department_id
		where u.id = $1`, userID).
		Scan(&p.Email, &p.Role, &p.Department, &p.IsServiceAccount, &p.Disabled)
	if err != nil {
		return FlowPerson{}, err
	}
	rows, err := tx.Query(ctx, `
		select lower(g.display_name), g.id::text
		from scim_group_members m join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
		where m.user_id = $1 and g.removed_at is null`, userID)
	if err != nil {
		return FlowPerson{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, id string
		if err := rows.Scan(&name, &id); err != nil {
			return FlowPerson{}, err
		}
		p.Groups = append(p.Groups, name, id)
	}
	return p, rows.Err()
}

// FlowApproverUsersTx lists the active, human users an approver entry
// covers, except those in skip. kind "source" lists owners and admins: the
// people today's approval notices go to.
func FlowApproverUsersTx(ctx context.Context, tx pgx.Tx, kind, value string, skip []uuid.UUID) ([]uuid.UUID, error) {
	if skip == nil {
		skip = []uuid.UUID{}
	}
	value = strings.TrimSpace(value)
	var q string
	switch kind {
	case "source":
		q = `role in ('owner', 'admin')`
	case "role":
		q = `lower(role) = lower($2)`
	case "department":
		// The organisation structure's department by name (PRD 15); a
		// person with no department_id yet falls back to the name on
		// their row (0520).
		q = `(department_id in (select o.id from org_units o where o.kind = 'department' and lower(trim(o.name)) = lower($2))
			or (department_id is null and department is not null and lower(trim(department)) = lower($2)))`
	case "user":
		q = `(id::text = lower($2) or lower(email) = lower($2))`
	case "group":
		q = `id in (select m.user_id from scim_group_members m join scim_groups g
			on g.tenant_id = m.tenant_id and g.id = m.group_id
			where g.removed_at is null and (lower(g.display_name) = lower($2) or g.id::text = lower($2)))`
	default:
		return nil, nil
	}
	rows, err := tx.Query(ctx, `select id from users
		where not disabled and not is_service_account and not (id = any($1)) and `+q+`
		order by email limit 200`, skip, value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUserDepartment sets (or, with "", clears) a member's department and
// writes the audit row in the same transaction. changed is false when the
// value was already that.
func (db *DB) SetUserDepartment(ctx context.Context, tenantID, userID uuid.UUID, department string, audit *AuditEntry) (bool, error) {
	var changed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// One department, in both places: the organisation structure's
		// department (found or created by name) and its name on the user
		// (setUserDepartmentTx).
		var err error
		changed, err = setUserDepartmentTx(ctx, tx, tenantID, userID, department)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFlowUserNotFound
		}
		if err != nil || !changed {
			return err
		}
		if audit != nil {
			audit.TenantID = tenantID
			_, err = db.AppendAuditTx(ctx, tx, *audit)
		}
		return err
	})
	return changed, err
}

// FlowSourceStatusTx reads the status of a source flow's row: a change
// request or an endpoint request. "missing" when the row is gone.
func FlowSourceStatusTx(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID) (string, error) {
	var q string
	switch kind {
	case FlowSourceChange:
		q = `select status from change_approvals where id = $1`
	case FlowSourceEndpoint:
		q = `select status from approval_requests where id = $1`
	default:
		return "", nil
	}
	var st string
	err := tx.QueryRow(ctx, q, id).Scan(&st)
	if errors.Is(err, pgx.ErrNoRows) {
		return "missing", nil
	}
	return st, err
}

// EndpointFlowSeed is a pending endpoint request that has no approval
// engine row yet, with what the engine row is built from. The person's
// name is deliberately not read: the engine row is shown in the unified
// inbox, and the endpoint request's own page applies pseudonyms.
type EndpointFlowSeed struct {
	TenantID    uuid.UUID
	ID          uuid.UUID
	Number      int64
	DeviceID    uuid.UUID
	Kind        string
	Channel     string
	PolicyName  string
	Destination string
	Operation   string
	Reason      string
	RequestedAt time.Time
	ExpiresAt   *time.Time
	Status      string
}

// EndpointFlowSeedTx reads one endpoint request as a seed.
func EndpointFlowSeedTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (EndpointFlowSeed, error) {
	var s EndpointFlowSeed
	err := tx.QueryRow(ctx, `
		select a.tenant_id, a.id, coalesce(a.number, 0), a.device_id, a.kind, a.channel, coalesce(p.name, ''),
		       coalesce(a.destination, ''), coalesce(a.operation, ''), coalesce(a.reason, ''),
		       a.requested_at, a.expires_at, a.status
		from approval_requests a
		left join policies p on p.tenant_id = a.tenant_id and p.id = a.policy_id
		where a.id = $1`, id).
		Scan(&s.TenantID, &s.ID, &s.Number, &s.DeviceID, &s.Kind, &s.Channel, &s.PolicyName,
			&s.Destination, &s.Operation, &s.Reason, &s.RequestedAt, &s.ExpiresAt, &s.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return EndpointFlowSeed{}, ErrApprovalNotFound
	}
	return s, err
}

// PendingEndpointRequestsWithoutFlow lists pending endpoint requests, across
// tenants, that have no engine row yet (ids only; each is then read inside
// its own tenant).
func (db *DB) PendingEndpointRequestsWithoutFlow(ctx context.Context, limit int) ([]PendingApprovalFlowRef, error) {
	if limit <= 0 {
		limit = 500
	}
	var out []PendingApprovalFlowRef
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select a.tenant_id, a.id from approval_requests a
			where a.status = 'pending'
			  and not exists (select 1 from approval_flow_requests f
			                  where f.tenant_id = a.tenant_id and f.source_kind = 'endpoint_request' and f.source_id = a.id)
			order by a.requested_at limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r PendingApprovalFlowRef
			if err := rows.Scan(&r.TenantID, &r.ID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
