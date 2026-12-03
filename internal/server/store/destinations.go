package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DistinctDestinations counts destinations this person already reached since
// the given time, on browser and AI channels. The event being scored is not
// in the table yet. An empty current destination is not added.
func (db *DB) DistinctDestinations(ctx context.Context, tenantID uuid.UUID, actor, current string, since time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(distinct destination_detail) from (
				select destination_detail from events
				where actor_user = $1 and occurred_at >= $2
				  and channel in ('browser_upload', 'ai_prompt', 'ai_response')
				  and destination_detail <> ''
				union
				select $3 where $3 <> ''
			) seen`, actor, since, current).Scan(&n)
	})
	return n, err
}
