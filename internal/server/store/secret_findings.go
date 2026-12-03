package store

import (
	"context"

	"github.com/dataspace-security/dssone/internal/secretdet"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SecretFindings counts events whose detector list names a secret-shaped
// pattern. The matched text is not selected.
func (db *DB) SecretFindings(ctx context.Context, tenantID uuid.UUID) ([]secretdet.Finding, error) {
	var out []secretdet.Finding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select key, count(*)
			from events
			cross join lateral jsonb_object_keys(matches) as key
			where key = any($1::text[])
			group by key
			order by key`, secretdet.Detectors())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row secretdet.Finding
			if err := rows.Scan(&row.Detector, &row.Events); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}
