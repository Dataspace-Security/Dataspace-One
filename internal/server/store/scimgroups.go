package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSCIMGroupExists is a group whose display name another current group of
// the tenant already uses (SCIM's uniqueness conflict).
var ErrSCIMGroupExists = errors.New("store: a group with this display name already exists")

// ErrSCIMMemberUnknown is a group member that is not a current human account
// of the tenant.
var ErrSCIMMemberUnknown = errors.New("store: group member is not a current user")

// SCIMGroup is an identity provider's group. Role, when set, is the built-in
// role its members are mapped to (never owner: the column's check refuses it);
// RBACRole is the name of a tenant-defined role the group carries, resolved in
// Go, so a dangling name grants nothing.
type SCIMGroup struct {
	TenantID    uuid.UUID
	ID          uuid.UUID
	DisplayName string
	ExternalID  *string
	Role        *string
	RBACRole    *string
	CreatedAt   time.Time
	RemovedAt   *time.Time
	Members     []uuid.UUID
}

// SCIMGroupChange is a partial update. Nil/false fields are left alone.
// ReplaceMembers, when non-nil, makes the member list exactly that list;
// Add and Remove then apply on top of it.
type SCIMGroupChange struct {
	DisplayName    *string
	SetExternalID  bool
	ExternalID     *string
	SetRole        bool
	Role           *string
	SetRBACRole    bool
	RBACRole       *string
	ReplaceMembers *[]uuid.UUID
	Add            []uuid.UUID
	Remove         []uuid.UUID
}

const scimGroupColumns = `tenant_id, id, display_name, external_id, role, rbac_role, created_at, removed_at`

func scanSCIMGroup(row pgx.Row) (SCIMGroup, error) {
	var g SCIMGroup
	err := row.Scan(&g.TenantID, &g.ID, &g.DisplayName, &g.ExternalID, &g.Role, &g.RBACRole, &g.CreatedAt, &g.RemovedAt)
	return g, err
}

func scimGroupNameTaken(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func scimGroupMembers(ctx context.Context, tx pgx.Tx, tenantID, groupID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		select user_id from scim_group_members
		where tenant_id = $1 and group_id = $2 order by added_at, user_id`, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// requireCurrentUsers fails with ErrSCIMMemberUnknown unless every id is a
// current (not removed) human account of the tenant.
func requireCurrentUsers(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ids []uuid.UUID) error {
	for _, id := range ids {
		var ok bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from users
			               where tenant_id = $1 and id = $2 and not is_service_account and removed_at is null)`,
			tenantID, id).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrSCIMMemberUnknown
		}
	}
	return nil
}

// RecomputeRoleFromGroups sets users.role to the highest-ranking built-in
// role among the user's non-removed groups that carry one (auditor < analyst
// < admin). It never touches an owner, never promotes to owner, never touches
// a service account or a removed account, and does nothing when no group the
// user is in carries a role. It runs inside the caller's transaction so a
// membership change and the role it implies commit together.
//
// An AdminHold in ctx (WithAdminHold) holds back Admin from anyone who is not
// one already, giving Analyst and listing them, or lists who became an Admin
// when the hold is off (M1).
func RecomputeRoleFromGroups(ctx context.Context, tx pgx.Tx, tenantID, userID uuid.UUID) error {
	var best *string
	err := tx.QueryRow(ctx, `
		select (array_agg(g.role order by case g.role
		                                      when 'admin' then 3
		                                      when 'analyst' then 2
		                                      when 'auditor' then 1
		                                  end desc))[1]
		from scim_group_members m
		join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
		where m.tenant_id = $1 and m.user_id = $2 and g.removed_at is null and g.role is not null`,
		tenantID, userID).Scan(&best)
	if err != nil {
		return fmt.Errorf("store: recompute role from groups: %w", err)
	}
	if best == nil {
		return nil
	}
	var cur string
	err = tx.QueryRow(ctx, `
		select role from users
		where tenant_id = $1 and id = $2 and not is_service_account and removed_at is null
		for update`, tenantID, userID).Scan(&cur)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: recompute role from groups: %w", err)
	}
	if cur == "owner" {
		return nil
	}
	target := *best
	// M1: a group mapping that would make someone an Admin. With the hold on
	// they get Analyst (the highest role below Admin) and the caller asks a
	// second person for the rest; an existing Admin keeps what they have.
	if target == "admin" && cur != "admin" {
		if h := adminHoldFrom(ctx); h != nil {
			if h.Hold {
				target = "analyst"
				h.Held = addHeld(h.Held, userID)
			} else {
				h.Promoted = addHeld(h.Promoted, userID)
			}
		}
	}
	if target == cur {
		return nil
	}
	_, err = tx.Exec(ctx, `
		update users set role = $3
		where tenant_id = $1 and id = $2 and role <> 'owner' and role <> $3
		  and not is_service_account and removed_at is null`, tenantID, userID, target)
	if err != nil {
		return fmt.Errorf("store: recompute role from groups: %w", err)
	}
	return nil
}

func recomputeAll(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, users []uuid.UUID) error {
	for _, u := range users {
		if err := RecomputeRoleFromGroups(ctx, tx, tenantID, u); err != nil {
			return err
		}
	}
	return nil
}

func addUnique(dst []uuid.UUID, src ...uuid.UUID) []uuid.UUID {
	for _, id := range src {
		if !slices.Contains(dst, id) {
			dst = append(dst, id)
		}
	}
	return dst
}

// CreateSCIMGroup creates a group with its initial members and recomputes the
// members' roles, in one transaction. ErrSCIMGroupExists on a duplicate display
// name, ErrSCIMMemberUnknown for a member that is not a current user.
func (db *DB) CreateSCIMGroup(ctx context.Context, g SCIMGroup) (SCIMGroup, error) {
	g.ID = NewID()
	members := addUnique(nil, g.Members...)
	err := db.InTenant(ctx, g.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := requireCurrentUsers(ctx, tx, g.TenantID, members); err != nil {
			return err
		}
		var err error
		g, err = scanSCIMGroup(tx.QueryRow(ctx, `
			insert into scim_groups (tenant_id, id, display_name, external_id, role, rbac_role)
			values ($1, $2, $3, $4, $5, $6)
			returning `+scimGroupColumns, g.TenantID, g.ID, g.DisplayName, g.ExternalID, g.Role, g.RBACRole))
		if err != nil {
			return err
		}
		for _, u := range members {
			if _, err := tx.Exec(ctx, `
				insert into scim_group_members (tenant_id, group_id, user_id) values ($1, $2, $3)`,
				g.TenantID, g.ID, u); err != nil {
				return err
			}
		}
		g.Members = members
		return recomputeAll(ctx, tx, g.TenantID, members)
	})
	switch {
	case errors.Is(err, ErrSCIMMemberUnknown):
		return SCIMGroup{}, err
	case err != nil && scimGroupNameTaken(err):
		return SCIMGroup{}, ErrSCIMGroupExists
	case err != nil:
		return SCIMGroup{}, fmt.Errorf("store: create scim group: %w", err)
	}
	if g.Members == nil {
		g.Members = []uuid.UUID{}
	}
	return g, nil
}

// GetSCIMGroup reads one group that has not been removed, with its members, or
// pgx.ErrNoRows.
func (db *DB) GetSCIMGroup(ctx context.Context, tenantID, id uuid.UUID) (SCIMGroup, error) {
	var g SCIMGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanSCIMGroup(tx.QueryRow(ctx, `
			select `+scimGroupColumns+` from scim_groups
			where tenant_id = $1 and id = $2 and removed_at is null`, tenantID, id))
		if err != nil {
			return err
		}
		g.Members, err = scimGroupMembers(ctx, tx, tenantID, id)
		return err
	})
	return g, err
}

// ListSCIMGroups lists the tenant's current groups with members, optionally
// only those whose display name equals displayName (case-insensitive).
func (db *DB) ListSCIMGroups(ctx context.Context, tenantID uuid.UUID, displayName string) ([]SCIMGroup, error) {
	var out []SCIMGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+scimGroupColumns+` from scim_groups
			where tenant_id = $1 and removed_at is null and ($2 = '' or lower(display_name) = lower($2))
			order by lower(display_name)`, tenantID, displayName)
		if err != nil {
			return err
		}
		for rows.Next() {
			g, err := scanSCIMGroup(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			if out[i].Members, err = scimGroupMembers(ctx, tx, tenantID, out[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: list scim groups: %w", err)
	}
	return out, nil
}

// UpdateSCIMGroup applies a partial change (attributes and/or membership) and
// recomputes the role of every affected user, all in one transaction. It
// returns the group as it now stands and the users whose membership or group
// role mapping changed. pgx.ErrNoRows when the group does not exist (or was
// removed), ErrSCIMGroupExists on a display-name clash, ErrSCIMMemberUnknown
// for a member that is not a current user.
func (db *DB) UpdateSCIMGroup(ctx context.Context, tenantID, id uuid.UUID, ch SCIMGroupChange) (SCIMGroup, []uuid.UUID, error) {
	var (
		g        SCIMGroup
		affected []uuid.UUID
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := scanSCIMGroup(tx.QueryRow(ctx, `
			select `+scimGroupColumns+` from scim_groups
			where tenant_id = $1 and id = $2 and removed_at is null for update`, tenantID, id))
		if err != nil {
			return err
		}
		before, err := scimGroupMembers(ctx, tx, tenantID, id)
		if err != nil {
			return err
		}
		if ch.DisplayName != nil {
			cur.DisplayName = *ch.DisplayName
		}
		if ch.SetExternalID {
			cur.ExternalID = ch.ExternalID
		}
		if ch.SetRole {
			cur.Role = ch.Role
		}
		if ch.SetRBACRole {
			cur.RBACRole = ch.RBACRole
		}
		if _, err := tx.Exec(ctx, `
			update scim_groups set display_name = $3, external_id = $4, role = $5, rbac_role = $6
			where tenant_id = $1 and id = $2`,
			tenantID, id, cur.DisplayName, cur.ExternalID, cur.Role, cur.RBACRole); err != nil {
			return err
		}

		after := slices.Clone(before)
		if ch.ReplaceMembers != nil {
			after = addUnique(nil, *ch.ReplaceMembers...)
		}
		after = addUnique(after, ch.Add...)
		after = slices.DeleteFunc(after, func(u uuid.UUID) bool { return slices.Contains(ch.Remove, u) })
		var added []uuid.UUID
		for _, u := range after {
			if !slices.Contains(before, u) {
				added = append(added, u)
			}
		}
		if err := requireCurrentUsers(ctx, tx, tenantID, added); err != nil {
			return err
		}
		for _, u := range before {
			if !slices.Contains(after, u) {
				if _, err := tx.Exec(ctx, `
					delete from scim_group_members where tenant_id = $1 and group_id = $2 and user_id = $3`,
					tenantID, id, u); err != nil {
					return err
				}
				affected = addUnique(affected, u)
			}
		}
		for _, u := range added {
			if _, err := tx.Exec(ctx, `
				insert into scim_group_members (tenant_id, group_id, user_id) values ($1, $2, $3)`,
				tenantID, id, u); err != nil {
				return err
			}
			affected = addUnique(affected, u)
		}
		if ch.SetRole {
			// The group's role mapping changed: everyone still in it is affected.
			affected = addUnique(affected, after...)
		}
		if err := recomputeAll(ctx, tx, tenantID, affected); err != nil {
			return err
		}
		cur.Members = after
		g = cur
		return nil
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, ErrSCIMMemberUnknown):
		return SCIMGroup{}, nil, err
	case err != nil && scimGroupNameTaken(err):
		return SCIMGroup{}, nil, ErrSCIMGroupExists
	case err != nil:
		return SCIMGroup{}, nil, fmt.Errorf("store: update scim group: %w", err)
	}
	return g, affected, nil
}

// RemoveSCIMGroup deletes a group: it is marked removed, its memberships are
// dropped, and each former member's role is recomputed from their remaining
// groups. Returns the former members. pgx.ErrNoRows when the group does not
// exist.
func (db *DB) RemoveSCIMGroup(ctx context.Context, tenantID, id uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	var members []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update scim_groups set removed_at = $3
			where tenant_id = $1 and id = $2 and removed_at is null`, tenantID, id, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		if members, err = scimGroupMembers(ctx, tx, tenantID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from scim_group_members where tenant_id = $1 and group_id = $2`,
			tenantID, id); err != nil {
			return err
		}
		return recomputeAll(ctx, tx, tenantID, members)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("store: remove scim group: %w", err)
	}
	return members, nil
}

// SCIMGroupRBACRoles returns the custom role names carried by the user's
// non-removed groups (shown on the user's RBAC page; UserCustomPermissions
// already folds them into the effective set). A name with no matching role
// grants nothing.
func (db *DB) SCIMGroupRBACRoles(ctx context.Context, tenantID, userID uuid.UUID) ([]string, error) {
	out := []string{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct g.rbac_role
			from scim_group_members m
			join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
			where m.tenant_id = $1 and m.user_id = $2 and g.removed_at is null and g.rbac_role is not null
			order by g.rbac_role`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return err
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: scim group rbac roles: %w", err)
	}
	return out, nil
}

// DeprovisionUser takes a human account out of service in ONE transaction:
// it suspends it (or, when remove is true, sets removed_at), ends every live
// session of the user, and revokes every service-account token the user
// created -- plus, if the account is itself a service account, its own tokens.
// A leaver therefore never leaves a working credential behind. It returns how
// many sessions and tokens it ended. pgx.ErrNoRows when the id is not a
// current account of the tenant.
func (db *DB) DeprovisionUser(ctx context.Context, tenantID, userID uuid.UUID, remove bool, now time.Time) (sessionsEnded, tokensRevoked int64, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tag pgconn.CommandTag
		var err error
		if remove {
			tag, err = tx.Exec(ctx, `
				update users set disabled = true, removed_at = $3
				where tenant_id = $1 and id = $2 and removed_at is null`, tenantID, userID, now)
		} else {
			tag, err = tx.Exec(ctx, `
				update users set disabled = true
				where tenant_id = $1 and id = $2 and removed_at is null`, tenantID, userID)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		tag, err = tx.Exec(ctx, `
			update sessions set revoked_at = $3
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3`,
			tenantID, userID, now)
		if err != nil {
			return err
		}
		sessionsEnded = tag.RowsAffected()
		tag, err = tx.Exec(ctx, `
			update service_account_tokens set revoked_at = $3
			where tenant_id = $1 and (created_by = $2 or user_id = $2) and revoked_at is null`,
			tenantID, userID, now)
		if err != nil {
			return err
		}
		tokensRevoked = tag.RowsAffected()
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, err
	}
	if err != nil {
		return 0, 0, fmt.Errorf("store: deprovision user: %w", err)
	}
	return sessionsEnded, tokensRevoked, nil
}
