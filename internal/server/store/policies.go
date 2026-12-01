package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrPolicyNameTaken is a create or rename onto a name another policy in the
// tenant already holds. Names are unique per tenant because an incident cites
// its policy by name in every notification and ticket, and two rules that read
// the same there are two rules nobody can tell apart.
var ErrPolicyNameTaken = errors.New("store: a policy with that name already exists")

// policyNameTaken reports whether err is the per-tenant name constraint.
func policyNameTaken(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		pgErr.ConstraintName == "policies_tenant_id_name_key"
}

// CreatePolicyTx inserts a new policy inside a transaction the caller holds,
// so the insert and the audit row that records it commit or roll back
// together. CreatePolicy is the one-transaction form for callers that need
// nothing written alongside the insert.
func (db *DB) CreatePolicyTx(ctx context.Context, tx pgx.Tx, p Policy) (Policy, error) {
	p.ID = NewID()
	if p.Severity == "" {
		p.Severity = "medium"
	}
	if p.EvalOrder == 0 {
		p.EvalOrder = 100
	}
	_, err := tx.Exec(ctx, `
		insert into policies (id, tenant_id, name, enabled, severity, eval_order)
		values ($1, $2, $3, $4, $5, $6)`,
		p.ID, p.TenantID, p.Name, p.Enabled, p.Severity, p.EvalOrder)
	if policyNameTaken(err) {
		return Policy{}, ErrPolicyNameTaken
	}
	if err != nil {
		return Policy{}, fmt.Errorf("store: create policy: %w", err)
	}
	return p, nil
}

func (db *DB) CreatePolicy(ctx context.Context, p Policy) (Policy, error) {
	var out Policy
	err := db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = db.CreatePolicyTx(ctx, tx, p)
		return err
	})
	return out, err
}

// PublishVersion appends an immutable version of a policy document.
//
// The version number is allocated under a row lock on the parent policy, so two
// concurrent editors get 3 and 4 rather than a duplicate-key error or, worse,
// one silently overwriting the other.
// PublishVersionTx appends the new version inside a transaction the caller
// holds, for the atomic change-and-record pairs (a policy update and its
// audit row). PublishVersion is the one-transaction form.
func (db *DB) PublishVersionTx(ctx context.Context, tx pgx.Tx, tenantID, policyID uuid.UUID, doc any, author *uuid.UUID) (int, error) {
	body, err := json.Marshal(doc)
	if err != nil {
		return 0, fmt.Errorf("store: marshal policy document: %w", err)
	}

	var version int
	if err := tx.QueryRow(ctx, `
		select current_version from policies where id = $1 for update`, policyID,
	).Scan(&version); err != nil {
		return 0, err
	}
	// Past every version on record, not only the current one: a
	// discarded draft (DiscardPolicyDraft, 0180) leaves current_version
	// behind its own versions, and a number is never reused -- an
	// incident cites a version number, and it must mean one rule.
	var highest int
	if err := tx.QueryRow(ctx, `
		select coalesce(max(version), 0) from policy_versions where policy_id = $1`, policyID,
	).Scan(&highest); err != nil {
		return 0, err
	}
	version = max(version, highest) + 1

	if _, err := tx.Exec(ctx, `
		insert into policy_versions (tenant_id, policy_id, version, document, created_by)
		values ($1, $2, $3, $4, $5)`,
		tenantID, policyID, version, body, author); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `
		update policies set current_version = $2, updated_at = now() where id = $1`,
		policyID, version); err != nil {
		return 0, err
	}
	return version, nil
}

func (db *DB) PublishVersion(ctx context.Context, tenantID, policyID uuid.UUID, doc any, author *uuid.UUID) (int, error) {
	var version int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		version, err = db.PublishVersionTx(ctx, tx, tenantID, policyID, doc, author)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: publish policy version: %w", err)
	}
	return version, nil
}

func (db *DB) ListPolicies(ctx context.Context, tenantID uuid.UUID) ([]Policy, error) {
	var out []Policy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, enabled, severity, eval_order, current_version
			from policies
			order by eval_order, id`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var p Policy
			if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Enabled,
				&p.Severity, &p.EvalOrder, &p.CurrentVersion); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// GetVersion reads one immutable policy version. Incidents cite a specific
// version, so this is how "what rule was in force when this fired" is answered.
func (db *DB) GetVersion(ctx context.Context, tenantID, policyID uuid.UUID, version int) (json.RawMessage, error) {
	var doc json.RawMessage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select document from policy_versions where policy_id = $1 and version = $2`,
			policyID, version).Scan(&doc)
	})
	return doc, err
}
