package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Change-approval breadth (gaps-p8, GC6; 0217).

// The two actions 0217 adds.
const (
	// ChangeActionRoleGrantAdmin is making someone an Owner or Admin. Other
	// role changes always apply directly.
	ChangeActionRoleGrantAdmin = "role.grant_admin"
	// ChangeActionIntegrationChange is adding, changing or removing a SIEM
	// destination, a ticketing destination or a playbook.
	ChangeActionIntegrationChange = "integration.change"
)

// Publish scopes.
const (
	PublishScopeAllRings    = "all_rings"
	PublishScopeBeyondPilot = "beyond_pilot"
)

// Who is told a change is waiting.
const (
	NotifyOwnersAdmins = "owners_admins"
	NotifyOwners       = "owners"
)

// ChangeApprovalPolicy is a tenant's approval rules.
type ChangeApprovalPolicy struct {
	ExpiryHours    int        `json:"expiry_hours"`
	PublishScope   string     `json:"publish_scope"`
	SecurityLocked bool       `json:"security_locked"`
	NotifyRoles    string     `json:"notify_roles"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// DefaultChangeApprovalPolicy is what a tenant with no row has: the rules as
// they were before 0217.
func DefaultChangeApprovalPolicy() ChangeApprovalPolicy {
	return ChangeApprovalPolicy{ExpiryHours: 24, PublishScope: PublishScopeAllRings, NotifyRoles: NotifyOwnersAdmins}
}

// Expiry is how long a request stays approvable.
func (p ChangeApprovalPolicy) Expiry() time.Duration {
	if p.ExpiryHours <= 0 {
		return 24 * time.Hour
	}
	return time.Duration(p.ExpiryHours) * time.Hour
}

// ValidExpiryHours is the windows a tenant may choose.
func ValidExpiryHours(h int) bool { return h == 24 || h == 72 || h == 168 }

// SecurityLockedAction says which actions "always on" locks to two-person.
func SecurityLockedAction(action string) bool {
	return action == ChangeActionAgentSecretsRotate || action == ChangeActionEnforcementDisable
}

// ChangeApprovalPolicyTx reads the policy inside a tenant transaction.
func ChangeApprovalPolicyTx(ctx context.Context, tx pgx.Tx) (ChangeApprovalPolicy, error) {
	p := DefaultChangeApprovalPolicy()
	var updated time.Time
	err := tx.QueryRow(ctx, `
		select expiry_hours, publish_scope, security_locked, notify_roles, updated_at
		from change_approval_policy`).Scan(&p.ExpiryHours, &p.PublishScope, &p.SecurityLocked,
		&p.NotifyRoles, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return ChangeApprovalPolicy{}, err
	}
	p.UpdatedAt = &updated
	return p, nil
}

// GetChangeApprovalPolicy reads a tenant's rules; no row reads as defaults.
func (db *DB) GetChangeApprovalPolicy(ctx context.Context, tenantID uuid.UUID) (ChangeApprovalPolicy, error) {
	var out ChangeApprovalPolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = ChangeApprovalPolicyTx(ctx, tx)
		return err
	})
	if err != nil {
		return ChangeApprovalPolicy{}, fmt.Errorf("store: change approval policy: %w", err)
	}
	return out, nil
}

// ChangeApprovalPolicyChange is a partial update; nil fields are kept.
type ChangeApprovalPolicyChange struct {
	ExpiryHours    *int
	PublishScope   *string
	SecurityLocked *bool
	NotifyRoles    *string
}

// SetChangeApprovalPolicy applies a change. Locking the security approvals
// also sets agent.secrets.rotate and enforcement.disable to two_person in the
// same transaction. The audit row is written in it too; build it with
// mkAudit, which is given the policy before and after.
func (db *DB) SetChangeApprovalPolicy(ctx context.Context, tenantID uuid.UUID, ch ChangeApprovalPolicyChange,
	by uuid.UUID, mkAudit func(before, after ChangeApprovalPolicy) AuditEntry) (before, after ChangeApprovalPolicy, err error) {
	if ch.ExpiryHours != nil && !ValidExpiryHours(*ch.ExpiryHours) {
		return before, after, fmt.Errorf("store: expiry_hours must be 24, 72 or 168")
	}
	if ch.PublishScope != nil && *ch.PublishScope != PublishScopeAllRings && *ch.PublishScope != PublishScopeBeyondPilot {
		return before, after, fmt.Errorf("store: publish_scope must be all_rings or beyond_pilot")
	}
	if ch.NotifyRoles != nil && *ch.NotifyRoles != NotifyOwnersAdmins && *ch.NotifyRoles != NotifyOwners {
		return before, after, fmt.Errorf("store: notify_roles must be owners_admins or owners")
	}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if before, err = ChangeApprovalPolicyTx(ctx, tx); err != nil {
			return err
		}
		next := before
		if ch.ExpiryHours != nil {
			next.ExpiryHours = *ch.ExpiryHours
		}
		if ch.PublishScope != nil {
			next.PublishScope = *ch.PublishScope
		}
		if ch.SecurityLocked != nil {
			next.SecurityLocked = *ch.SecurityLocked
		}
		if ch.NotifyRoles != nil {
			next.NotifyRoles = *ch.NotifyRoles
		}
		if _, err := tx.Exec(ctx, `
			insert into change_approval_policy (tenant_id, expiry_hours, publish_scope,
			    security_locked, notify_roles, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, now())
			on conflict (tenant_id) do update
			set expiry_hours = excluded.expiry_hours, publish_scope = excluded.publish_scope,
			    security_locked = excluded.security_locked, notify_roles = excluded.notify_roles,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, next.ExpiryHours, next.PublishScope, next.SecurityLocked, next.NotifyRoles, by); err != nil {
			return err
		}
		if next.SecurityLocked {
			for _, a := range []string{ChangeActionAgentSecretsRotate, ChangeActionEnforcementDisable} {
				if _, err := tx.Exec(ctx, `
					insert into change_approval_settings (tenant_id, action, mode, updated_by, updated_at)
					values ($1, $2, 'two_person', $3, now())
					on conflict (tenant_id, action) do update
					set mode = 'two_person', updated_by = excluded.updated_by, updated_at = now()`,
					tenantID, a, by); err != nil {
					return err
				}
			}
		}
		if after, err = ChangeApprovalPolicyTx(ctx, tx); err != nil {
			return err
		}
		audit := mkAudit(before, after)
		audit.TenantID = tenantID
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return ChangeApprovalPolicy{}, ChangeApprovalPolicy{}, fmt.Errorf("store: set change approval policy: %w", err)
	}
	return before, after, nil
}

// ChangeApprovers lists the active people who should be told a request is
// waiting: owners, and admins unless ownersOnly, never the requester.
func (db *DB) ChangeApprovers(ctx context.Context, tenantID uuid.UUID, ownersOnly bool, except uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from users
			where not disabled and not is_service_account and id <> $1
			  and (role = 'owner' or (not $2 and role = 'admin'))
			order by email`, except, ownersOnly)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: change approvers: %w", err)
	}
	return out, nil
}

// ResumeRolloutAutoPromote lets a policy rollout widen on its own again, the
// way its speed does (a cautious rollout never does): after a second person
// approved widening it past the pilot ring.
func (db *DB) ResumeRolloutAutoPromote(ctx context.Context, tenantID uuid.UUID, rolloutID string) error {
	id, err := uuid.Parse(rolloutID)
	if err != nil {
		return err
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update policy_rollouts set auto_promote = (speed <> 'cautious')
			where id = $1 and status = 'rolling'`, id)
		return err
	})
}
