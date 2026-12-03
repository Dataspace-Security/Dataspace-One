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

// PriorDestinationEvents counts earlier browser and AI events from this person
// to this exact destination. The event being scored is not in the table yet.
func (db *DB) PriorDestinationEvents(ctx context.Context, tenantID uuid.UUID, actor, destination string, at time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and destination_detail = $2
			  and occurred_at <= $3
			  and channel in ('browser_upload', 'ai_prompt', 'ai_response')`,
			actor, destination, at).Scan(&n)
	})
	return n, err
}

// PriorChannelEvents counts earlier events from this person on this channel.
// The event being scored is not in the table yet.
func (db *DB) PriorChannelEvents(ctx context.Context, tenantID uuid.UUID, actor, channel string, at time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and channel = $2 and occurred_at <= $3`,
			actor, channel, at).Scan(&n)
	})
	return n, err
}
