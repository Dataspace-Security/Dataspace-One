package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IncidentRelated returns, for the single-incident read (G6), the other
// incidents about the same person or on the same device -- newest first, at
// most limit -- and how many other incidents the same person has in total.
// Scoped by RLS like every tenant read; the person is compared as recorded,
// before any pseudonymising, which the caller applies to what it shows.
func (db *DB) IncidentRelated(ctx context.Context, tenantID uuid.UUID, inc Incident, limit int) ([]uuid.UUID, int, error) {
	if limit <= 0 || limit > 20 {
		limit = 3
	}
	var ids []uuid.UUID
	var samePerson int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from incidents
			where id <> $1
			  and (($2::text <> '' and user_ref = $2) or ($3::uuid is not null and device_id = $3))
			order by last_seen desc, id desc
			limit $4`, inc.ID, inc.UserRef, inc.DeviceID, limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if inc.UserRef == "" {
			return nil
		}
		return tx.QueryRow(ctx,
			`select count(*) from incidents where id <> $1 and user_ref = $2`,
			inc.ID, inc.UserRef).Scan(&samePerson)
	})
	return ids, samePerson, err
}
