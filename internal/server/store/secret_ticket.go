package store

import (
	"context"

	"github.com/dataspace-security/dssone/internal/secretdet"
	"github.com/jackc/pgx/v5"
)

// MarkSecretTickets marks open incidents that have a secret-shaped detector
// match and have not been marked yet. Historical incidents are stamped so a
// first deploy does not email every open case (N7); only a match in the last
// 24 hours is returned for notice. The matched text is not selected.
func (db *DB) MarkSecretTickets(ctx context.Context) ([]RiskThresholdBreach, error) {
	var out []RiskThresholdBreach
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with marked as (
				update incidents i
				set secret_ticket_at = now()
				where i.secret_ticket_at is null
				  and i.status not in ('resolved', 'closed')
				  and exists (
				    select 1 from events e
				    where e.tenant_id = i.tenant_id
				      and e.incident_id = i.id
				      and jsonb_typeof(e.matches) = 'object'
				      and e.matches ?| $1::text[]
				  )
				returning i.id, i.tenant_id,
				  exists (
				    select 1 from events e
				    where e.tenant_id = i.tenant_id
				      and e.incident_id = i.id
				      and e.occurred_at > now() - interval '24 hours'
				      and jsonb_typeof(e.matches) = 'object'
				      and e.matches ?| $1::text[]
				  ) as notify
			)
			select id, tenant_id from marked where notify`, secretdet.Detectors())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b RiskThresholdBreach
			if err := rows.Scan(&b.ID, &b.TenantID); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}
