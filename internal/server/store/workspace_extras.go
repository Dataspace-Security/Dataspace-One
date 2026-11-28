package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Workspace extras (0223, GC12): the workspace profile the Settings
// "Workspace" tile edits, and the one-time copy of policy definitions into a
// workspace made from the console.

// TenantProfile is what the profile card shows and an owner may change.
type TenantProfile struct {
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Region    string    `json:"region"`
	TestData  bool      `json:"test_data"`
	CreatedAt time.Time `json:"created_at"`
}

// GetTenantProfile reads the caller's own tenant row.
func (db *DB) GetTenantProfile(ctx context.Context, tenantID uuid.UUID) (TenantProfile, error) {
	var p TenantProfile
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select name, slug, coalesce(region, ''), test_data, created_at from tenants where id = $1`,
			tenantID).Scan(&p.Name, &p.Slug, &p.Region, &p.TestData, &p.CreatedAt)
	})
	if err != nil {
		return TenantProfile{}, fmt.Errorf("store: tenant profile: %w", err)
	}
	return p, nil
}

// SetTenantProfile writes the editable fields and returns the row as it was
// before, for the audit row's before/after.
func (db *DB) SetTenantProfile(ctx context.Context, tenantID uuid.UUID, name string, testData bool) (TenantProfile, error) {
	var before TenantProfile
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select name, slug, coalesce(region, ''), test_data, created_at from tenants where id = $1 for update`,
			tenantID).Scan(&before.Name, &before.Slug, &before.Region, &before.TestData, &before.CreatedAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update tenants set name = $2, test_data = $3 where id = $1`, tenantID, name, testData)
		return err
	})
	if err != nil {
		return TenantProfile{}, fmt.Errorf("store: set tenant profile: %w", err)
	}
	return before, nil
}

// ActiveMemberRole is the role an enabled, human member holds in a tenant,
// read system-scoped because the question is asked from another tenant
// (the copy runs in the new workspace's sign-up). pgx.ErrNoRows when the
// user is not an enabled member there.
func (db *DB) ActiveMemberRole(ctx context.Context, tenantID, userID uuid.UUID) (string, error) {
	var role string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select u.role from users u join tenants t on t.id = u.tenant_id
			where u.tenant_id = $1 and u.id = $2 and not u.disabled and not u.is_service_account
			  and t.deleted_at is null`, tenantID, userID).Scan(&role)
	})
	return role, err
}

// CopiedPolicy names one policy a copy made.
type CopiedPolicy struct {
	SourceID uuid.UUID `json:"source_id"`
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
}

// CopyPoliciesAsDrafts copies every policy definition of from (its name,
// severity, order, stage and current document) into to, each switched off
// and as an unpublished edit: no bundle is built and nothing is published,
// so no device sees any of it until someone in to turns a policy on and
// publishes. A policy with no document yet is skipped. One transaction per
// side: the source is read under its own RLS, the copies are written under
// the destination's.
func (db *DB) CopyPoliciesAsDrafts(ctx context.Context, from, to uuid.UUID, author *uuid.UUID) ([]CopiedPolicy, error) {
	type src struct {
		id        uuid.UUID
		name      string
		severity  string
		evalOrder int
		stage     string
		doc       json.RawMessage
	}
	var sources []src
	err := db.InTenant(ctx, from, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.id, p.name, p.severity, p.eval_order, p.stage, v.document
			from policies p
			join policy_versions v on v.policy_id = p.id and v.version = p.current_version
			order by p.eval_order, p.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s src
			if err := rows.Scan(&s.id, &s.name, &s.severity, &s.evalOrder, &s.stage, &s.doc); err != nil {
				return err
			}
			sources = append(sources, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: read policies to copy: %w", err)
	}
	out := []CopiedPolicy{}
	if len(sources) == 0 {
		return out, nil
	}
	err = db.InTenant(ctx, to, func(ctx context.Context, tx pgx.Tx) error {
		for _, s := range sources {
			id := NewID()
			if _, err := tx.Exec(ctx, `
				insert into policies (id, tenant_id, name, enabled, severity, eval_order, stage, current_version)
				values ($1, $2, $3, false, $4, $5, $6, 1)`,
				id, to, s.name, s.severity, s.evalOrder, s.stage); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				insert into policy_versions (tenant_id, policy_id, version, document, created_by)
				values ($1, $2, 1, $3, $4)`, to, id, s.doc, author); err != nil {
				return err
			}
			out = append(out, CopiedPolicy{SourceID: s.id, ID: id, Name: s.name})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: copy policies: %w", err)
	}
	return out, nil
}
