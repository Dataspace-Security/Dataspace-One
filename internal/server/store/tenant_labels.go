package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TenantLabel is one tenant's own classification level, beyond the four
// built-in ones detection.Label ships with. detection.Label's own doc
// comment has always said a tenant can define its own hierarchy without
// code changes to that package -- this table is what actually lets them,
// and internal/detection's ParseLabelNameIn/LabelFloorIn are the read side
// that checks it.
type TenantLabel struct {
	ID        uuid.UUID  `json:"id"`
	TenantID  uuid.UUID  `json:"tenant_id"`
	Name      string     `json:"name"`
	Rank      int        `json:"rank"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
}

// PutTenantLabel creates or replaces one of a tenant's custom labels,
// matched by name. Replace rather than version: a rank is policy
// configuration, not evidence, and there is no reader for a label's past
// rank once it has been corrected.
func (db *DB) PutTenantLabel(ctx context.Context, l TenantLabel) (TenantLabel, error) {
	err := db.InTenant(ctx, l.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into tenant_labels (id, tenant_id, name, rank, created_by)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, name) do update
			set rank = excluded.rank
			returning id, created_at`,
			NewID(), l.TenantID, l.Name, l.Rank, l.CreatedBy,
		).Scan(&l.ID, &l.CreatedAt)
	})
	if err != nil {
		return TenantLabel{}, fmt.Errorf("store: put tenant label: %w", err)
	}
	return l, nil
}

// ListTenantLabels returns a tenant's custom labels ordered by rank, low to
// high -- the order a hierarchy reads in, and the order bundle compilation
// and the console both want it in without sorting again.
func (db *DB) ListTenantLabels(ctx context.Context, tenantID uuid.UUID) ([]TenantLabel, error) {
	var out []TenantLabel
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, rank, created_at, created_by
			from tenant_labels
			order by rank, name`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var l TenantLabel
			if err := rows.Scan(&l.ID, &l.TenantID, &l.Name, &l.Rank,
				&l.CreatedAt, &l.CreatedBy); err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteTenantLabel removes one of a tenant's custom labels by name. A file
// floored with it keeps its existing classification; only a future
// set/clear stops recognising the name, the same "removing a reference
// stops future use, it does not rewrite history" behaviour
// DeleteFingerprint and DeleteDataset already follow.
func (db *DB) DeleteTenantLabel(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from tenant_labels where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
