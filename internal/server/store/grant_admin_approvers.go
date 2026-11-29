package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Who may be the second person on an Owner/Admin grant (role.grant_admin),
// since the round-4 decision of 2026-11-29: any other active human member
// of the workspace who signs in to the console, whatever their role -- never
// the requester, never the person the grant elevates, never a service
// account or an API key (the API layer applies those rules; this file only
// reads the rows they need).

// ConsoleRoles are the built-in roles that sign in to the console. The
// self-service "employee" role does not: it reaches only its own pages.
var ConsoleRoles = []string{"owner", "admin", "analyst", "auditor"}

// MemberStanding reads what the approver rules need to know about one
// account: its role, whether it is active (not removed, not suspended) and
// whether it is a service account. ok is false when there is no such account.
func (db *DB) MemberStanding(ctx context.Context, tenantID, userID uuid.UUID) (role string, active, machine, ok bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select role, removed_at is null and not disabled, is_service_account
			from users where id = $1`, userID).Scan(&role, &active, &machine)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, false, false, nil
	}
	if err != nil {
		return "", false, false, false, fmt.Errorf("store: member standing: %w", err)
	}
	return role, active, machine, true, nil
}

// GrantAdminApprovers lists the people who may approve an Owner/Admin grant:
// every active human console member except those in except (the requester,
// the person behind a token, the people the grant would elevate). roles,
// when not empty, narrows the list to those roles. Ordered by email.
func (db *DB) GrantAdminApprovers(ctx context.Context, tenantID uuid.UUID, except []uuid.UUID, roles []string) ([]uuid.UUID, error) {
	if len(roles) == 0 {
		roles = ConsoleRoles
	}
	if except == nil {
		except = []uuid.UUID{}
	}
	return db.idList(ctx, tenantID, "grant admin approvers", `
		select id from users
		where removed_at is null and not disabled and not is_service_account
		  and role = any($1) and role = any($2) and not (id = any($3))
		order by email`, ConsoleRoles, roles, except)
}

// RBACRoleHolderIDs lists the active members who hold a custom role, directly
// or through a SCIM group: the people an edit to the role reaches.
func (db *DB) RBACRoleHolderIDs(ctx context.Context, tenantID uuid.UUID, name string) ([]uuid.UUID, error) {
	return db.idList(ctx, tenantID, "rbac role holders", `
		select distinct u.id from users u
		where u.removed_at is null and not u.disabled
		  and (exists (select 1 from rbac_role_assignments a where a.user_id = u.id and a.role_name = $1)
		       or exists (select 1 from scim_group_members m
		                  join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
		                  where m.user_id = u.id and g.removed_at is null and g.rbac_role = $1))`, name)
}

// SCIMGroupMemberIDs lists the active members of a SCIM group: the people
// a role mapping on it reaches.
func (db *DB) SCIMGroupMemberIDs(ctx context.Context, tenantID, groupID uuid.UUID) ([]uuid.UUID, error) {
	return db.idList(ctx, tenantID, "scim group members", `
		select distinct u.id from scim_group_members m
		join users u on u.tenant_id = m.tenant_id and u.id = m.user_id
		where m.group_id = $1 and u.removed_at is null and not u.disabled`, groupID)
}

func (db *DB) idList(ctx context.Context, tenantID uuid.UUID, what, query string, args ...any) ([]uuid.UUID, error) {
	out := []uuid.UUID{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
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
		return nil, fmt.Errorf("store: %s: %w", what, err)
	}
	return out, nil
}

// PendingRBACGrant is a custom-role change that waits for a second person
// because it would make someone Owner- or Admin-equivalent (N7): a role
// given to a person (Route "rbac.user_roles", UserID set) or admin-level
// permissions added to a role (Route "rbac.role_update", RoleName set).
type PendingRBACGrant struct {
	ApprovalID uuid.UUID `json:"approval_id"`
	Route      string    `json:"route"`
	UserID     uuid.UUID `json:"user_id,omitempty"`
	RoleName   string    `json:"role_name,omitempty"`
	// Roles are the custom roles a held assignment adds, when the request
	// recorded them (empty for one stored before they were).
	Roles     []string  `json:"roles,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PendingRBACGrants lists every pending, unexpired custom-role grant, newest
// first, so the Roles page can mark them after a reload (M-5).
func (db *DB) PendingRBACGrants(ctx context.Context, tenantID uuid.UUID) ([]PendingRBACGrant, error) {
	out := []PendingRBACGrant{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, params->>'route', coalesce(params->'path_values'->>'id', ''),
			       coalesce(params->'path_values'->>'name', ''),
			       array(select jsonb_array_elements_text(
			           case when jsonb_typeof(params->'custom_roles') = 'array'
			                then params->'custom_roles' else '[]'::jsonb end)),
			       expires_at
			from change_approvals
			where action = $1 and status = 'pending' and expires_at > now()
			  and params->>'route' in ('rbac.user_roles', 'rbac.role_update')
			order by requested_at desc`, ChangeActionRoleGrantAdmin)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				g   PendingRBACGrant
				uid string
			)
			if err := rows.Scan(&g.ApprovalID, &g.Route, &uid, &g.RoleName, &g.Roles, &g.ExpiresAt); err != nil {
				return err
			}
			if g.Route == "rbac.user_roles" {
				id, err := uuid.Parse(uid)
				if err != nil {
					continue
				}
				g.UserID, g.RoleName = id, ""
			} else if g.RoleName == "" {
				continue
			}
			if len(g.Roles) == 0 {
				g.Roles = nil
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending rbac grants: %w", err)
	}
	return out, nil
}

// PendingInvitation is an Owner or Admin invitation waiting for a second
// person, as the Members page shows it.
type PendingInvitation struct {
	ApprovalID uuid.UUID `json:"approval_id"`
	// Emails are the addresses it would invite; empty for a request stored
	// before they were recorded beside the sealed body.
	Emails []string `json:"emails"`
	// Role is "owner" or "admin"; empty for an older request.
	Role      string    `json:"role,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PendingInvitations lists every pending, unexpired role.grant_admin request
// that would create invitations, newest first.
func (db *DB) PendingInvitations(ctx context.Context, tenantID uuid.UUID) ([]PendingInvitation, error) {
	out := []PendingInvitation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id,
			       array(select jsonb_array_elements_text(
			           case when jsonb_typeof(params->'invitees') = 'array'
			                then params->'invitees' else '[]'::jsonb end)),
			       coalesce(params->>'role', ''), expires_at
			from change_approvals
			where action = $1 and status = 'pending' and expires_at > now()
			  and params->>'route' = 'invitation.create'
			order by requested_at desc`, ChangeActionRoleGrantAdmin)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g PendingInvitation
			if err := rows.Scan(&g.ApprovalID, &g.Emails, &g.Role, &g.ExpiresAt); err != nil {
				return err
			}
			if g.Emails == nil {
				g.Emails = []string{}
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending invitations: %w", err)
	}
	return out, nil
}
