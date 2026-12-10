package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AppRule is one app-control rule: an application blocked (or recorded, in
// audit mode) when it starts.
type AppRule struct {
	ID    uuid.UUID `json:"id"`
	Match string    `json:"match"` // sha256 | path | name | publisher | thumbprint | team_id | package
	// Action is block or allow (0570).
	Action    string    `json:"action"`
	Value     string    `json:"value"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// MaxAppRules bounds a tenant's rules: every one travels in each device's
// signed ops document.
const MaxAppRules = 500

var (
	ErrAppRuleExists  = errors.New("store: that app-control rule already exists")
	ErrTooManyAppRule = fmt.Errorf("store: at most %d app-control rules", MaxAppRules)
	ErrAppRuleMissing = errors.New("store: no such app-control rule")
)

// ListAppRules returns the tenant's rules, oldest first.
func (db *DB) ListAppRules(ctx context.Context, tenantID uuid.UUID) ([]AppRule, error) {
	out := []AppRule{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, match, value, note, created_at, created_by, action
			from app_control_rules where tenant_id = $1 order by created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AppRule
			if err := rows.Scan(&r.ID, &r.Match, &r.Value, &r.Note, &r.CreatedAt, &r.CreatedBy, &r.Action); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// AddAppRule stores a rule the caller has already normalised.
func (db *DB) AddAppRule(ctx context.Context, tenantID uuid.UUID, r AppRule) (AppRule, error) {
	if r.Action == "" {
		r.Action = "block"
	}
	r.ID = NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from app_control_rules where tenant_id = $1`, tenantID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxAppRules {
			return ErrTooManyAppRule
		}
		tag, err := tx.Exec(ctx, `insert into app_control_rules (id, tenant_id, match, value, note, created_by, action)
			values ($1, $2, $3, $4, $5, $6, $7) on conflict (tenant_id, match, value) do nothing`,
			r.ID, tenantID, r.Match, r.Value, r.Note, r.CreatedBy, r.Action)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAppRuleExists
		}
		return tx.QueryRow(ctx, `select created_at from app_control_rules where id = $1`, r.ID).Scan(&r.CreatedAt)
	})
	return r, err
}

// DeleteAppRule removes a rule.
func (db *DB) DeleteAppRule(ctx context.Context, tenantID, id uuid.UUID) (AppRule, error) {
	var r AppRule
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `delete from app_control_rules where tenant_id = $1 and id = $2
			returning id, match, value, note, created_at, created_by, action`, tenantID, id).
			Scan(&r.ID, &r.Match, &r.Value, &r.Note, &r.CreatedAt, &r.CreatedBy, &r.Action)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAppRuleMissing
		}
		return err
	})
	return r, err
}
