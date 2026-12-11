package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Change-approval storage (0083). The decision logic lives in
// internal/server/changeapproval; this file is rows and nothing else. The
// *Tx functions run inside a tenant transaction the caller holds, so a status
// change and its audit row commit together.

// The actions a tenant can put behind two-person approval. The same list is the
// check constraint in 0083.
const (
	ChangeActionEnforcementDisable = "enforcement.disable"
	ChangeActionRetention          = "retention.change"
	ChangeActionBilling            = "billing.change"
	// ChangeActionBundlePublish is publishing a policy bundle (0094). An
	// emergency-speed publish always needs a second person; a tenant can put
	// every publish behind one.
	ChangeActionBundlePublish = "bundle.publish"
	// ChangeActionAgentUpdateStart is starting an agent update (0643). An
	// emergency-speed start always needs a second person; a tenant can put
	// every start behind one.
	ChangeActionAgentUpdateStart = "agentupdate.start"
	// ChangeActionPatchExpedite is "expedite this KEV patch now" (0112): an
	// emergency deployment that skips the ring waits. A tenant can put it
	// behind a second person.
	ChangeActionPatchExpedite = "patch.expedite"
	// ChangeActionBreakGlassActivate is a break-glass elevation that, because
	// the owner turned on the workspace's two-person mode
	// (tenant_identity_settings.breakglass_two_person, 0131), waits for a
	// second, different, step-up-proven approver before it takes effect. It
	// is not a change-approval *setting*: the mode lives on the identity
	// settings, so an administrator's per-action list
	// (change_approval_settings) never carries it and the 0131 migration
	// widens only change_approvals.
	ChangeActionBreakGlassActivate = "breakglass.activate"
)

// Approval modes.
const (
	ChangeModeDirect    = "direct"
	ChangeModeTwoPerson = "two_person"
)

// Change-approval statuses.
const (
	ChangeStatusPending           = "pending"
	ChangeStatusApproved          = "approved"
	ChangeStatusDenied            = "denied"
	ChangeStatusExpired           = "expired"
	ChangeStatusCancelled         = "cancelled"
	ChangeStatusApprovedApplyFail = "approved_apply_failed"
)

// ChangeAction reports whether a string is an action 0083 accepts.
func ChangeAction(a string) bool {
	switch a {
	case ChangeActionEnforcementDisable, ChangeActionRetention, ChangeActionBilling,
		ChangeActionBundlePublish, ChangeActionAgentUpdateStart, ChangeActionAgentSecretsRotate,
		ChangeActionScriptRunHigh, ChangeActionRemoteUnattended, ChangeActionPatchExpedite,
		ChangeActionBreakGlassActivate,
		// PRD 16 (0532): a just-in-time elevation, always two-person.
		ChangeActionJITAccess,
		// gaps-p8 (GC6, 0217)
		ChangeActionRoleGrantAdmin, ChangeActionIntegrationChange,
		// PRD 1.4 (0491)
		ChangeActionLabelDowngrade,
		// PRD 39 (0550): deleting discovered files, always two-person.
		ChangeActionDiscoveryDelete,
		// PRD Part D 20 (0580): always two-person, no setting
		ChangeActionEDRResponse:
		return true
	}
	return false
}

// ErrChangeApprovalNotFound is returned when no such request exists in the tenant.
var ErrChangeApprovalNotFound = errors.New("store: change approval not found")

// ChangeApproval is one request.
type ChangeApproval struct {
	TenantID         uuid.UUID       `json:"-"`
	ID               uuid.UUID       `json:"id"`
	Action           string          `json:"action"`
	Params           json.RawMessage `json:"params"`
	Reason           string          `json:"reason"`
	RequestedBy      uuid.UUID       `json:"requested_by"`
	RequestedByEmail string          `json:"requested_by_email"`
	RequestedAt      time.Time       `json:"requested_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	Status           string          `json:"status"`
	DecidedBy        *uuid.UUID      `json:"decided_by,omitempty"`
	DecidedByEmail   string          `json:"decided_by_email,omitempty"`
	DecidedAt        *time.Time      `json:"decided_at,omitempty"`
	DecisionNote     string          `json:"decision_note,omitempty"`
	// RequestedByHuman is the person behind the request: RequestedBy for a
	// console session, the minter of the service-account token that filed
	// it, nil where nobody is recorded (0240). The approver is never this
	// person either. Not served: who minted which token is the API keys
	// page's business, not every approver's.
	RequestedByHuman *uuid.UUID `json:"-"`
}

const changeApprovalCols = `a.tenant_id, a.id, a.action, a.params::text, a.reason, a.requested_by,
	coalesce(ru.email, ''), a.requested_at, a.expires_at, a.status, a.decided_by,
	coalesce(du.email, ''), a.decided_at, coalesce(a.decision_note, ''), a.requested_by_human`

const changeApprovalFrom = `from change_approvals a
	left join users ru on ru.tenant_id = a.tenant_id and ru.id = a.requested_by
	left join users du on du.tenant_id = a.tenant_id and du.id = a.decided_by`

func scanChangeApproval(row pgx.Row) (ChangeApproval, error) {
	var (
		a      ChangeApproval
		params string
	)
	if err := row.Scan(&a.TenantID, &a.ID, &a.Action, &params, &a.Reason, &a.RequestedBy,
		&a.RequestedByEmail, &a.RequestedAt, &a.ExpiresAt, &a.Status, &a.DecidedBy,
		&a.DecidedByEmail, &a.DecidedAt, &a.DecisionNote, &a.RequestedByHuman); err != nil {
		return ChangeApproval{}, err
	}
	a.Params = json.RawMessage(params)
	return a, nil
}

// DefaultChangeMode is an action's mode in a workspace that never set one.
// Every action applies directly by default except role.grant_admin: since
// the round-4 decision (2026-11-29) nobody becomes an Owner or Admin
// without a second person unless the workspace's owner switches that off.
// The second person can be any other active member (api/role_grant_authority.go),
// so a new single-owner workspace is not locked out of adding its first admin.
func DefaultChangeMode(action string) string {
	if action == ChangeActionRoleGrantAdmin {
		return ChangeModeTwoPerson
	}
	return ChangeModeDirect
}

// ChangeApprovalModeTx reads the mode for one action; no row means the
// action's default (DefaultChangeMode).
func ChangeApprovalModeTx(ctx context.Context, tx pgx.Tx, action string) (string, error) {
	var mode string
	err := tx.QueryRow(ctx, `select mode from change_approval_settings where action = $1`, action).Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultChangeMode(action), nil
	}
	if err != nil {
		return "", err
	}
	return mode, nil
}

// ChangeApprovalMode reads the mode for one action of a tenant.
func (db *DB) ChangeApprovalMode(ctx context.Context, tenantID uuid.UUID, action string) (string, error) {
	mode := DefaultChangeMode(action)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		mode, err = ChangeApprovalModeTx(ctx, tx, action)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store: change approval mode: %w", err)
	}
	return mode, nil
}

// ChangeApprovalSettings returns the mode of every action, its default
// (DefaultChangeMode) where unset.
func (db *DB) ChangeApprovalSettings(ctx context.Context, tenantID uuid.UUID) (map[string]string, error) {
	out := map[string]string{
		ChangeActionEnforcementDisable: ChangeModeDirect,
		ChangeActionRetention:          ChangeModeDirect,
		ChangeActionBilling:            ChangeModeDirect,
		ChangeActionBundlePublish:      ChangeModeDirect,
		ChangeActionAgentSecretsRotate: ChangeModeDirect,
		ChangeActionPatchExpedite:      ChangeModeDirect,
		ChangeActionRoleGrantAdmin:     DefaultChangeMode(ChangeActionRoleGrantAdmin),
		ChangeActionIntegrationChange:  ChangeModeDirect,
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select action, mode from change_approval_settings`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var action, mode string
			if err := rows.Scan(&action, &mode); err != nil {
				return err
			}
			out[action] = mode
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: change approval settings: %w", err)
	}
	return out, nil
}

// SetChangeApprovalMode upserts one action's mode and writes the audit row in
// the same transaction.
func (db *DB) SetChangeApprovalMode(ctx context.Context, tenantID uuid.UUID, action, mode string, updatedBy uuid.UUID, audit AuditEntry) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into change_approval_settings (tenant_id, action, mode, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id, action) do update
			set mode = excluded.mode, updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, action, mode, updatedBy); err != nil {
			return err
		}
		audit.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set change approval mode: %w", err)
	}
	return nil
}

// InsertChangeApprovalTx stores a pending request.
func InsertChangeApprovalTx(ctx context.Context, tx pgx.Tx, a ChangeApproval) error {
	_, err := tx.Exec(ctx, `
		insert into change_approvals
			(tenant_id, id, action, params, reason, requested_by, requested_at, expires_at, status,
			 requested_by_human)
		values ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, 'pending', $9)`,
		a.TenantID, a.ID, a.Action, string(a.Params), a.Reason, a.RequestedBy, a.RequestedAt, a.ExpiresAt,
		a.RequestedByHuman)
	return err
}

// LockChangeApprovalTx reads one request FOR UPDATE, so two deciders serialise.
func LockChangeApprovalTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (ChangeApproval, error) {
	// FOR UPDATE OF a: the joined users rows are not ours to lock.
	a, err := scanChangeApproval(tx.QueryRow(ctx,
		`select `+changeApprovalCols+` `+changeApprovalFrom+` where a.id = $1 for update of a`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ChangeApproval{}, ErrChangeApprovalNotFound
	}
	return a, err
}

// UpdateChangeApprovalTx records a decision (or an expiry or cancellation).
func UpdateChangeApprovalTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, status string, decidedBy *uuid.UUID, note string, at time.Time) error {
	_, err := tx.Exec(ctx, `
		update change_approvals
		set status = $2, decided_by = $3, decided_at = $4, decision_note = nullif($5, '')
		where id = $1`, id, status, decidedBy, at, note)
	return err
}

// SetChangeApprovalStatus changes only the status, for the post-commit
// outcome of an action that could not run inside the deciding transaction.
func (db *DB) SetChangeApprovalStatus(ctx context.Context, tenantID, id uuid.UUID, status string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update change_approvals set status = $2 where id = $1`, id, status)
		return err
	})
}

// GetChangeApproval reads one request.
func (db *DB) GetChangeApproval(ctx context.Context, tenantID, id uuid.UUID) (ChangeApproval, error) {
	var a ChangeApproval
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, err = scanChangeApproval(tx.QueryRow(ctx,
			`select `+changeApprovalCols+` `+changeApprovalFrom+` where a.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ChangeApproval{}, ErrChangeApprovalNotFound
	}
	return a, err
}

// ListChangeApprovals lists requests newest first, optionally of one status.
func (db *DB) ListChangeApprovals(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]ChangeApproval, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	out := []ChangeApproval{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select `+changeApprovalCols+` `+changeApprovalFrom+`
			 where ($1::text = '' or a.status = $1)
			 order by a.requested_at desc limit $2`, status, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanChangeApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list change approvals: %w", err)
	}
	return out, nil
}
