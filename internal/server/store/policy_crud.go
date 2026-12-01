package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PolicyDetail is a policy with the document of its current version.
type PolicyDetail struct {
	Policy
	Document json.RawMessage `json:"document"`
	// Description and TemplateID: the list's plain line and the catalogue
	// template the policy came from (0180).
	Description string `json:"description"`
	TemplateID  string `json:"template_id,omitempty"`
}

// GetPolicy reads a policy and its current version's document.
func (db *DB) GetPolicy(ctx context.Context, tenantID, policyID uuid.UUID) (PolicyDetail, error) {
	var out PolicyDetail

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Left join: a policy created but never published has no version yet,
		// and the editor still needs to be able to open it.
		return tx.QueryRow(ctx, `
			select p.id, p.tenant_id, p.name, p.enabled, p.severity, p.eval_order,
			       p.current_version, coalesce(pv.document, '{}'::jsonb),
			       p.description, coalesce(p.template_id, '')
			from policies p
			left join policy_versions pv
			  on pv.policy_id = p.id and pv.version = p.current_version
			where p.id = $1`, policyID,
		).Scan(&out.ID, &out.TenantID, &out.Name, &out.Enabled, &out.Severity,
			&out.EvalOrder, &out.CurrentVersion, &out.Document,
			&out.Description, &out.TemplateID)
	})
	return out, err
}

// UpdatePolicy changes a policy's metadata.
//
// Name, severity, order, and the enabled flag live on the policy row rather
// than in the immutable version document, so renaming a rule or turning it off
// does not write a new version. An auditor asking what was in force on a given
// date is asking about the rule, not its label.
// UpdatePolicyTx changes the policy row inside a transaction the caller holds.
// UpdatePolicy is the one-transaction form.
func (db *DB) UpdatePolicyTx(ctx context.Context, tx pgx.Tx, p Policy) error {
	tag, err := tx.Exec(ctx, `
		update policies
		set name = $2, severity = $3, eval_order = $4, enabled = $5, updated_at = now()
		where id = $1`,
		p.ID, p.Name, p.Severity, p.EvalOrder, p.Enabled)
	if policyNameTaken(err) {
		return ErrPolicyNameTaken
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) UpdatePolicy(ctx context.Context, tenantID uuid.UUID, p Policy) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.UpdatePolicyTx(ctx, tx, p)
	})
}

// SetPolicyEnabledTx toggles a policy without touching anything else, inside a
// transaction the caller holds. SetPolicyEnabled is the one-transaction form.
func (db *DB) SetPolicyEnabledTx(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, enabled bool) error {
	tag, err := tx.Exec(ctx, `
		update policies set enabled = $2, updated_at = now() where id = $1`,
		policyID, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) SetPolicyEnabled(ctx context.Context, tenantID, policyID uuid.UUID, enabled bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetPolicyEnabledTx(ctx, tx, policyID, enabled)
	})
}

// DeletePolicy removes a policy and its versions.
//
// Deliberately does not touch incidents that cite it: an incident references
// the version that produced it, and deleting the rule must not rewrite the
// record of what happened. The foreign key is ON DELETE SET NULL for exactly
// that reason.
// DeletePolicyTx removes the policy and its versions inside a transaction the
// caller holds. DeletePolicy is the one-transaction form.
func (db *DB) DeletePolicyTx(ctx context.Context, tx pgx.Tx, policyID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `delete from policies where id = $1`, policyID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) DeletePolicy(ctx context.Context, tenantID, policyID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.DeletePolicyTx(ctx, tx, policyID)
	})
}

// ListPolicyVersions returns the version history of one policy, newest first.
func (db *DB) ListPolicyVersions(ctx context.Context, tenantID, policyID uuid.UUID) ([]PolicyVersion, error) {
	var out []PolicyVersion

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select pv.version, pv.document, pv.created_at, pv.created_by,
			       d.version is not null, coalesce(u.email, '')
			from policy_versions pv
			left join policy_version_discards d
			  on d.policy_id = pv.policy_id and d.version = pv.version
			left join users u on u.id = pv.created_by
			where pv.policy_id = $1
			order by pv.version desc`, policyID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var v PolicyVersion
			if err := rows.Scan(&v.Version, &v.Document, &v.CreatedAt, &v.CreatedBy,
				&v.Discarded, &v.CreatedByEmail); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list policy versions: %w", err)
	}
	return out, nil
}

// PolicySeverity is the severity an administrator gave a policy, which an
// incident it produces takes on (internal/server/ingest severityCache).
func (db *DB) PolicySeverity(ctx context.Context, tenantID, policyID uuid.UUID) (string, error) {
	var sev string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select severity from policies where id = $1`, policyID).Scan(&sev)
	})
	return sev, err
}
