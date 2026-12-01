package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// M1 (2026-11-28): nobody becomes an Owner or Admin without a second person
// when the workspace's role.grant_admin setting is two_person -- not through
// the Members page, and not through SSO, SAML, SCIM or an API key either.
// This file holds the rows those paths need; the decisions are in
// internal/server/api/admin_grants.go.

// AdminHold is carried in the context of a SCIM group write so that
// RecomputeRoleFromGroups can tell the caller who a group mapping would have
// made an Admin.
//
// With Hold set (the workspace wants a second person for Admin grants), a
// person who is not already an Owner or Admin is given Analyst -- the
// highest role below Admin -- instead, and is listed in Held so the caller
// can ask for the rest. Without it the role is applied as before, and
// everyone who became an Admin that way is listed in Promoted, so the grant
// is still audited.
//
// An Owner or an existing Admin is never touched by the hold: it never takes
// anything away.
type AdminHold struct {
	Hold     bool
	Held     []uuid.UUID
	Promoted []uuid.UUID
}

type adminHoldKey struct{}

// WithAdminHold returns ctx carrying h.
func WithAdminHold(ctx context.Context, h *AdminHold) context.Context {
	return context.WithValue(ctx, adminHoldKey{}, h)
}

func adminHoldFrom(ctx context.Context) *AdminHold {
	h, _ := ctx.Value(adminHoldKey{}).(*AdminHold)
	return h
}

// SetOIDCDefaultRole changes only the role an account created on first OIDC
// sign-in gets; the rest of the configuration (and the recovery code a full
// save rotates) is left exactly as it is. ErrNoOIDCConfig when the
// workspace has no OIDC configuration.
func (db *DB) SetOIDCDefaultRole(ctx context.Context, tenantID uuid.UUID, role string) error {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenant_oidc set default_role = $2, updated_at = now() where tenant_id = $1`,
			tenantID, role)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set oidc default role: %w", err)
	}
	if n == 0 {
		return ErrNoOIDCConfig
	}
	return nil
}

// SetSAMLRoles changes only the SAML role mapping: the default role when
// defaultRole is not empty, and each group in groupRoles (added or
// replaced; groups not named are kept). ErrNoSAMLConfig when the workspace
// has no SAML configuration.
// SetSAMLRolesTx changes the SAML role mapping inside a transaction the
// caller holds, so the change and its audit row commit together.
// SetSAMLRoles is the one-transaction form.
func (db *DB) SetSAMLRolesTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, defaultRole string, groupRoles map[string]string) error {
	var (
		raw []byte
		def string
	)
	if err := tx.QueryRow(ctx, `
		select group_roles, default_role from tenant_saml where tenant_id = $1 for update`, tenantID,
	).Scan(&raw, &def); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSAMLConfig
		}
		return err
	}
	current := map[string]string{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &current); err != nil {
			return fmt.Errorf("decode group roles: %w", err)
		}
	}
	for g, r := range groupRoles {
		current[g] = r
	}
	if defaultRole != "" {
		def = defaultRole
	}
	enc, err := json.Marshal(current)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		update tenant_saml set group_roles = $2, default_role = $3, updated_at = now()
		where tenant_id = $1`, tenantID, enc, def); err != nil {
		return fmt.Errorf("store: set saml roles: %w", err)
	}
	return nil
}

func (db *DB) SetSAMLRoles(ctx context.Context, tenantID uuid.UUID, defaultRole string, groupRoles map[string]string) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetSAMLRolesTx(ctx, tx, tenantID, defaultRole, groupRoles)
	})
	if errors.Is(err, ErrNoSAMLConfig) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: set saml roles: %w", err)
	}
	return nil
}

// PendingReplay finds a pending, unexpired request of action that would
// replay the same change: the same route, the same path values and, when
// plain is given, the same unsealed body. It is how a repeated sign-in or a
// repeated SCIM push asks once rather than once per attempt.
func (db *DB) PendingReplay(ctx context.Context, tenantID uuid.UUID, action, route string,
	pathValues map[string]string, plain json.RawMessage) (uuid.UUID, bool, error) {
	if pathValues == nil {
		pathValues = map[string]string{}
	}
	pv, err := json.Marshal(pathValues)
	if err != nil {
		return uuid.Nil, false, err
	}
	var body *string
	if len(plain) > 0 {
		s := string(plain)
		body = &s
	}
	var id uuid.UUID
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id from change_approvals
			where action = $1 and status = 'pending' and expires_at > now()
			  and params->>'route' = $2
			  and coalesce(params->'path_values', '{}'::jsonb) = $3::jsonb
			  and ($4::jsonb is null or params->'plain' = $4::jsonb)
			order by requested_at desc limit 1`,
			action, route, string(pv), body).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("store: pending replay: %w", err)
	}
	return id, true, nil
}

// RecentlyRefusedReplay finds the newest request of action that would
// replay the same change (route, path values, unsealed body), came the same
// way (via) for the same reasons (basis), and was refused at or after since:
// denied, or -- with withExpired -- left to expire (marked expired, or still
// pending past its expiry). It is how a SCIM push that keeps asking for a
// role a second person already refused does not file it again on every
// push (NEW-M1).
func (db *DB) RecentlyRefusedReplay(ctx context.Context, tenantID uuid.UUID, action, route string,
	pathValues map[string]string, plain json.RawMessage, via, basis string, since time.Time, withExpired bool) (uuid.UUID, bool, error) {
	if pathValues == nil {
		pathValues = map[string]string{}
	}
	pv, err := json.Marshal(pathValues)
	if err != nil {
		return uuid.Nil, false, err
	}
	var body *string
	if len(plain) > 0 {
		s := string(plain)
		body = &s
	}
	var id uuid.UUID
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id from change_approvals
			where action = $1
			  and params->>'route' = $2
			  and coalesce(params->'path_values', '{}'::jsonb) = $3::jsonb
			  and ($4::jsonb is null or params->'plain' = $4::jsonb)
			  and coalesce(params->>'via', '') = $5
			  and coalesce(params->>'basis', '') = $6
			  and (status = 'denied'
			       or ($8 and (status = 'expired' or (status = 'pending' and expires_at <= now()))))
			  and coalesce(decided_at, expires_at) >= $7
			order by coalesce(decided_at, expires_at) desc limit 1`,
			action, route, string(pv), body, via, basis, since, withExpired).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("store: recently refused replay: %w", err)
	}
	return id, true, nil
}

// LastElevationRequest is the newest Owner or Admin grant a sign-in or SCIM
// push filed for a person (via "oidc", "saml" or "scim"), with its status as
// it stands -- a pending request past its expiry reads "expired" -- and the
// role it asked for. ok is false when none was ever filed that way.
func (db *DB) LastElevationRequest(ctx context.Context, tenantID, userID uuid.UUID, via string) (status, role string, ok bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select case when status = 'pending' and expires_at <= now() then 'expired' else status end,
			       coalesce(params->>'role', '')
			from change_approvals
			where action = $1 and params->>'route' = 'user.role'
			  and params->'path_values'->>'id' = $2 and coalesce(params->>'via', '') = $3
			order by requested_at desc limit 1`,
			ChangeActionRoleGrantAdmin, userID.String(), via).Scan(&status, &role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("store: last elevation request: %w", err)
	}
	return status, role, true, nil
}

// SCIMMemberAddedAt is when a person joined a SCIM group, zero when they
// are not in it.
func (db *DB) SCIMMemberAddedAt(ctx context.Context, tenantID, groupID, userID uuid.UUID) (time.Time, error) {
	var at time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select added_at from scim_group_members where group_id = $1 and user_id = $2`,
			groupID, userID).Scan(&at)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("store: scim member added at: %w", err)
	}
	return at, nil
}

// SCIMAdminGroupFor names one live Admin-mapped SCIM group the person is in,
// ok false when none: what a reactivated SCIM account would be an Admin
// through.
func (db *DB) SCIMAdminGroupFor(ctx context.Context, tenantID, userID uuid.UUID) (name string, ok bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select g.display_name from scim_group_members m
			join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
			where m.user_id = $1 and g.removed_at is null and g.role = 'admin'
			order by lower(g.display_name) limit 1`, userID).Scan(&name)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: scim admin group: %w", err)
	}
	return name, true, nil
}

// PendingGroupRole is a SCIM group's Admin mapping waiting for a second
// person.
type PendingGroupRole struct {
	ApprovalID uuid.UUID
	Role       string
}

// PendingSCIMGroupRoles maps each SCIM group with a pending, unexpired
// mapping request (route scim.group_role) to it, so the groups page can say
// "Admin mapping waiting for approval" rather than nothing.
func (db *DB) PendingSCIMGroupRoles(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]PendingGroupRole, error) {
	out := map[uuid.UUID]PendingGroupRole{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct on (params->'path_values'->>'id')
			       params->'path_values'->>'id', id, coalesce(params->>'role', '')
			from change_approvals
			where action = $1 and status = 'pending' and expires_at > now()
			  and params->>'route' = 'scim.group_role'
			order by params->'path_values'->>'id', requested_at desc`, ChangeActionRoleGrantAdmin)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var gid string
			var p PendingGroupRole
			if err := rows.Scan(&gid, &p.ApprovalID, &p.Role); err != nil {
				return err
			}
			if id, err := uuid.Parse(gid); err == nil {
				out[id] = p
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending scim group roles: %w", err)
	}
	return out, nil
}

// PendingRoleGrant is a role change waiting for a second person, as the
// Members page shows it.
type PendingRoleGrant struct {
	ApprovalID uuid.UUID
	UserID     uuid.UUID
	// Role is the role asked for ("owner" or "admin"); empty for a request
	// stored before the role was recorded beside the sealed body.
	Role string
	// Via is where the grant came from: "oidc", "saml", "scim", or empty
	// for a change made on the Members page.
	Via       string
	ExpiresAt time.Time
}

// PendingRoleGrants lists every pending, unexpired role.grant_admin request
// that replays a role change on one person, newest first.
func (db *DB) PendingRoleGrants(ctx context.Context, tenantID uuid.UUID) ([]PendingRoleGrant, error) {
	out := []PendingRoleGrant{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, params->'path_values'->>'id',
			       coalesce(params->>'role', params->'plain'->>'role', ''),
			       coalesce(params->>'via', ''), expires_at
			from change_approvals
			where action = $1 and status = 'pending' and expires_at > now()
			  and params->>'route' = 'user.role'
			order by requested_at desc`, ChangeActionRoleGrantAdmin)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				g   PendingRoleGrant
				uid *string
			)
			if err := rows.Scan(&g.ApprovalID, &uid, &g.Role, &g.Via, &g.ExpiresAt); err != nil {
				return err
			}
			if uid == nil {
				continue
			}
			id, err := uuid.Parse(*uid)
			if err != nil {
				continue
			}
			g.UserID = id
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending role grants: %w", err)
	}
	return out, nil
}

// ServiceAccountRoleByEmail reports the role of the service account with
// this email, and whether there is one.
func (db *DB) ServiceAccountRoleByEmail(ctx context.Context, tenantID uuid.UUID, email string) (string, bool, error) {
	var role string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select role from users where email = $1 and is_service_account`, email).Scan(&role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: service account by email: %w", err)
	}
	return role, true, nil
}

func addHeld(list []uuid.UUID, id uuid.UUID) []uuid.UUID {
	if slices.Contains(list, id) {
		return list
	}
	return append(list, id)
}
