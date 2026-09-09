package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateTenant provisions a tenant.
//
// System-scoped by necessity: there is no tenant to bind to until this row
// exists. This is one of the few legitimate uses of the BYPASSRLS pool.
func (db *DB) CreateTenant(ctx context.Context, slug, name, edition string) (Tenant, error) {
	t := Tenant{ID: NewID(), Slug: slug, Name: name, Edition: edition}
	if t.Edition == "" {
		t.Edition = "saas"
	}

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into tenants (id, slug, name, edition)
			values ($1, $2, $3, $4)
			returning created_at`,
			t.ID, t.Slug, t.Name, t.Edition,
		).Scan(&t.CreatedAt)
	})
	if err != nil {
		return Tenant{}, fmt.Errorf("store: create tenant: %w", err)
	}
	return t, nil
}

// GetTenant reads the caller's own tenant. RLS makes any other tenant's id
// return pgx.ErrNoRows rather than a row, so no explicit check is needed here --
// which is the entire point of putting the boundary in the database.
func (db *DB) GetTenant(ctx context.Context, tenantID uuid.UUID) (Tenant, error) {
	var t Tenant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, slug, name, edition, created_at
			from tenants
			where id = $1`, tenantID,
		).Scan(&t.ID, &t.Slug, &t.Name, &t.Edition, &t.CreatedAt)
	})
	if err != nil {
		return Tenant{}, err
	}
	return t, nil
}

func (db *DB) CreateUser(ctx context.Context, u User) (User, error) {
	u.ID = NewID()
	if u.Role == "" {
		u.Role = "analyst"
	}
	err := db.InTenant(ctx, u.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, may_view_evidence)
			values ($1, $2, $3, $4, $5, $6)`,
			u.ID, u.TenantID, u.Email, u.DisplayName, u.Role, u.MayViewEvidence)
		return err
	})
	if err != nil {
		return User{}, fmt.Errorf("store: create user: %w", err)
	}
	return u, nil
}

// FindUser looks up a user by tenant slug and email.
//
// System-scoped, and one of the few places that legitimately is: authentication
// happens before a tenant is known, so there is no tenant to bind to yet. This
// is the only cross-tenant read on the login path, it matches on an exact slug
// and email, and it returns one row.
func (db *DB) FindUser(ctx context.Context, tenantSlug, email string) (User, error) {
	var u User
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select u.id, u.tenant_id, u.email, coalesce(u.display_name, ''),
			       u.role, u.may_view_evidence, u.disabled
			from users u
			join tenants t on t.id = u.tenant_id
			where t.slug = $1 and u.email = $2 and t.deleted_at is null`,
			tenantSlug, email,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role, &u.MayViewEvidence, &u.Disabled)
	})
	if err != nil {
		return User{}, err
	}
	if u.Disabled {
		return User{}, pgx.ErrNoRows
	}
	return u, nil
}

func (db *DB) ListUsers(ctx context.Context, tenantID uuid.UUID) ([]User, error) {
	var out []User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// No tenant predicate. That is deliberate: RLS supplies it, and a test
		// in isolation_test.go proves that omitting it is safe.
		rows, err := tx.Query(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role, may_view_evidence, disabled
			from users
			order by email`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var u User
			if err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName,
				&u.Role, &u.MayViewEvidence, &u.Disabled); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}
