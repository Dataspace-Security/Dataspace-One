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

// ErrRBACRoleExists is a create for a custom role name the tenant already uses.
var ErrRBACRoleExists = errors.New("store: a role with this name already exists")

// ErrRBACRoleUnknown is an assignment that names a role the tenant has not
// defined.
var ErrRBACRoleUnknown = errors.New("store: no such role")

// RBACRole is a tenant-defined named role: a set of permission strings that
// ADD to a user's built-in role. The strings are validated against the
// catalogue by the caller (internal/server/rbac), never here, so a catalogue
// change needs no migration.
type RBACRole struct {
	TenantID    uuid.UUID
	Name        string
	Description string
	Permissions []string
	CreatedBy   *uuid.UUID
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const rbacRoleColumns = `tenant_id, name, description, permissions, created_by, created_at, updated_at`

func scanRBACRole(row pgx.Row) (RBACRole, error) {
	var r RBACRole
	err := row.Scan(&r.TenantID, &r.Name, &r.Description, &r.Permissions, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListRBACRoles lists a tenant's custom roles by name.
func (db *DB) ListRBACRoles(ctx context.Context, tenantID uuid.UUID) ([]RBACRole, error) {
	var out []RBACRole
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+rbacRoleColumns+` from rbac_roles order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRBACRole(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list rbac roles: %w", err)
	}
	return out, nil
}

// RBACRoleHolders counts the members each custom role is assigned to
// directly, by role name; a role nobody holds is absent. Roles reaching
// people through a SCIM group are not counted here.
func (db *DB) RBACRoleHolders(ctx context.Context, tenantID uuid.UUID) (map[string]int, error) {
	out := map[string]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select role_name, count(*) from rbac_role_assignments group by role_name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				name string
				n    int
			)
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			out[name] = n
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: rbac role holders: %w", err)
	}
	return out, nil
}

// GetRBACRole reads one custom role, or pgx.ErrNoRows.
func (db *DB) GetRBACRole(ctx context.Context, tenantID uuid.UUID, name string) (RBACRole, error) {
	var r RBACRole
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRBACRole(tx.QueryRow(ctx, `select `+rbacRoleColumns+` from rbac_roles where name = $1`, name))
		return err
	})
	return r, err
}

// CreateRBACRole stores a new custom role. ErrRBACRoleExists on a duplicate
// name. A reserved built-in name is refused by the table's check constraint.
func (db *DB) CreateRBACRole(ctx context.Context, r RBACRole) (RBACRole, error) {
	if r.Permissions == nil {
		r.Permissions = []string{}
	}
	err := db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRBACRole(tx.QueryRow(ctx, `
			insert into rbac_roles (tenant_id, name, description, permissions, created_by)
			values ($1, $2, $3, $4, $5)
			returning `+rbacRoleColumns, r.TenantID, r.Name, r.Description, r.Permissions, r.CreatedBy))
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return RBACRole{}, ErrRBACRoleExists
	}
	if err != nil {
		return RBACRole{}, fmt.Errorf("store: create rbac role: %w", err)
	}
	return r, nil
}

// UpdateRBACRole replaces a custom role's description and permissions.
// pgx.ErrNoRows when the role does not exist.
func (db *DB) UpdateRBACRole(ctx context.Context, tenantID uuid.UUID, name, description string, permissions []string) (RBACRole, error) {
	if permissions == nil {
		permissions = []string{}
	}
	var r RBACRole
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRBACRole(tx.QueryRow(ctx, `
			update rbac_roles set description = $3, permissions = $4, updated_at = now()
			where tenant_id = $1 and name = $2
			returning `+rbacRoleColumns, tenantID, name, description, permissions))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RBACRole{}, err
	}
	if err != nil {
		return RBACRole{}, fmt.Errorf("store: update rbac role: %w", err)
	}
	return r, nil
}

// DeleteRBACRole removes a custom role; its assignments go with it (cascade),
// so every holder loses the role's permissions on their very next request.
// pgx.ErrNoRows when the role does not exist.
func (db *DB) DeleteRBACRole(ctx context.Context, tenantID uuid.UUID, name string) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from rbac_roles where tenant_id = $1 and name = $2`, tenantID, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: delete rbac role: %w", err)
	}
	return nil
}

// ListUserRBACRoles lists the custom role names assigned to a user.
func (db *DB) ListUserRBACRoles(ctx context.Context, tenantID, userID uuid.UUID) ([]string, error) {
	out := []string{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select role_name from rbac_role_assignments
			where tenant_id = $1 and user_id = $2 order by role_name`, tenantID, userID)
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
		return nil, fmt.Errorf("store: list user rbac roles: %w", err)
	}
	return out, nil
}

// SetUserRBACRoles replaces the custom roles assigned to a user, in one
// transaction. ErrRBACRoleUnknown when a name is not a defined role;
// pgx.ErrNoRows when the user does not exist in the tenant.
// RBACRoleHoldersBelowAdmin counts the active members below Owner/Admin who
// hold a custom role, directly or through a SCIM group: whom adding a
// permission to the role reaches.
func (db *DB) RBACRoleHoldersBelowAdmin(ctx context.Context, tenantID uuid.UUID, name string) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(distinct u.id) from users u
			where u.role not in ('owner', 'admin') and u.removed_at is null and not u.disabled
			  and (exists (select 1 from rbac_role_assignments a where a.user_id = u.id and a.role_name = $1)
			       or exists (select 1 from scim_group_members m
			                  join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
			                  where m.user_id = u.id and g.removed_at is null and g.rbac_role = $1))`,
			name).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: rbac role holders: %w", err)
	}
	return n, nil
}

func (db *DB) SetUserRBACRoles(ctx context.Context, tenantID, userID uuid.UUID, names []string, assignedBy *uuid.UUID) error {
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from users where tenant_id = $1 and id = $2)`,
			tenantID, userID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return pgx.ErrNoRows
		}
		for _, n := range names {
			var ok bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from rbac_roles where tenant_id = $1 and name = $2)`,
				tenantID, n).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return ErrRBACRoleUnknown
			}
		}
		if _, err := tx.Exec(ctx, `delete from rbac_role_assignments where tenant_id = $1 and user_id = $2`,
			tenantID, userID); err != nil {
			return err
		}
		for _, n := range names {
			if _, err := tx.Exec(ctx, `
				insert into rbac_role_assignments (tenant_id, user_id, role_name, assigned_by)
				values ($1, $2, $3, $4)`, tenantID, userID, n, assignedBy); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, ErrRBACRoleUnknown) || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: set user rbac roles: %w", err)
	}
	return nil
}

// UserCustomPermissions returns the union of the permissions of every custom
// role the user holds, directly assigned or carried by one of their current
// SCIM groups (scim_groups.rbac_role). A name that no longer matches a defined
// role grants nothing. Never cached: removing an assignment or deleting a role takes effect on the next
// request. A user with no assignments gets an empty (non-nil) slice.
func (db *DB) UserCustomPermissions(ctx context.Context, tenantID, userID uuid.UUID) ([]string, error) {
	out := []string{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select r.permissions
			from rbac_roles r
			where r.tenant_id = $1
			  and (r.name in (select a.role_name from rbac_role_assignments a
			                  where a.tenant_id = $1 and a.user_id = $2)
			    or r.name in (select g.rbac_role
			                  from scim_group_members m
			                  join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
			                  where m.tenant_id = $1 and m.user_id = $2
			                    and g.removed_at is null and g.rbac_role is not null))`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var perms []string
			if err := rows.Scan(&perms); err != nil {
				return err
			}
			for _, p := range perms {
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: user custom permissions: %w", err)
	}
	return out, nil
}
