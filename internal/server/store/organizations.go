package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Organization groups one customer's workspaces (PRD 45).
type Organization struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// OrgWorkspace is one workspace of an organisation, as anyone in it may see.
type OrgWorkspace struct {
	TenantID uuid.UUID `json:"id"`
	Slug     string    `json:"slug"`
	Name     string    `json:"name"`
	Plan     string    `json:"plan"`
}

var (
	ErrInOrganization  = errors.New("store: that workspace already belongs to an organisation")
	ErrNoOrganization  = errors.New("store: that workspace belongs to no organisation")
	ErrOrgNameRequired = errors.New("store: an organisation name of 1 to 120 characters is required")
)

func orgName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 120 {
		return "", ErrOrgNameRequired
	}
	return name, nil
}

// OrganizationOf returns the workspace's organisation, or ErrNoOrganization.
func (db *DB) OrganizationOf(ctx context.Context, tenantID uuid.UUID) (Organization, error) {
	var o Organization
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select o.id, o.name, o.created_at, o.created_by
			from tenants t join organizations o on o.id = t.organization_id
			where t.id = $1`, tenantID).Scan(&o.ID, &o.Name, &o.CreatedAt, &o.CreatedBy)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNoOrganization
	}
	return o, err
}

// CreateOrganization starts an organisation with the workspace in it.
func (db *DB) CreateOrganization(ctx context.Context, tenantID uuid.UUID, name, by string, now time.Time) (Organization, error) {
	name, err := orgName(name)
	if err != nil {
		return Organization{}, err
	}
	o := Organization{ID: NewID(), Name: name, CreatedAt: now.UTC(), CreatedBy: by}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var cur *uuid.UUID
		if err := tx.QueryRow(ctx, `select organization_id from tenants where id = $1 for update`, tenantID).Scan(&cur); err != nil {
			return err
		}
		if cur != nil {
			return ErrInOrganization
		}
		if _, err := tx.Exec(ctx, `insert into organizations (id, name, created_at, created_by) values ($1, $2, $3, $4)`,
			o.ID, o.Name, o.CreatedAt, o.CreatedBy); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update tenants set organization_id = $2 where id = $1`, tenantID, o.ID)
		return err
	})
	return o, err
}

// RenameOrganization renames the workspace's organisation.
func (db *DB) RenameOrganization(ctx context.Context, tenantID uuid.UUID, name string) (Organization, error) {
	name, err := orgName(name)
	if err != nil {
		return Organization{}, err
	}
	o, err := db.OrganizationOf(ctx, tenantID)
	if err != nil {
		return Organization{}, err
	}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update organizations set name = $2 where id = $1`, o.ID, name)
		return err
	})
	o.Name = name
	return o, err
}

// AttachWorkspace adds a workspace to an organisation. The caller has
// proven the person asking owns both.
func (db *DB) AttachWorkspace(ctx context.Context, orgID, tenantID uuid.UUID) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var cur *uuid.UUID
		if err := tx.QueryRow(ctx, `select organization_id from tenants where id = $1 and deleted_at is null for update`,
			tenantID).Scan(&cur); err != nil {
			return err
		}
		if cur != nil {
			if *cur == orgID {
				return nil
			}
			return ErrInOrganization
		}
		_, err := tx.Exec(ctx, `update tenants set organization_id = $2 where id = $1`, tenantID, orgID)
		return err
	})
}

// DetachWorkspace takes a workspace out of its organisation; an
// organisation left with no workspace is removed.
func (db *DB) DetachWorkspace(ctx context.Context, tenantID uuid.UUID) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var cur *uuid.UUID
		if err := tx.QueryRow(ctx, `select organization_id from tenants where id = $1 for update`, tenantID).Scan(&cur); err != nil {
			return err
		}
		if cur == nil {
			return ErrNoOrganization
		}
		if _, err := tx.Exec(ctx, `update tenants set organization_id = null where id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from organizations o where o.id = $1
			and not exists (select 1 from tenants t where t.organization_id = o.id)`, *cur)
		return err
	})
}

// OrganizationWorkspaces lists an organisation's live workspaces by name.
func (db *DB) OrganizationWorkspaces(ctx context.Context, orgID uuid.UUID) ([]OrgWorkspace, error) {
	out := []OrgWorkspace{}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, slug, name, plan from tenants
			where organization_id = $1 and deleted_at is null order by lower(name), slug`, orgID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w OrgWorkspace
			if err := rows.Scan(&w.TenantID, &w.Slug, &w.Name, &w.Plan); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}
