package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// riskLookback bounds first-use / prior-count queries so ingest does not
// scan every partition for the life of the tenant (N5).
const riskLookback = 90 * 24 * time.Hour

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
// to this exact destination within riskLookback. The event being scored is not
// in the table yet.
func (db *DB) PriorDestinationEvents(ctx context.Context, tenantID uuid.UUID, actor, destination string, at time.Time) (int, error) {
	var n int
	since := at.Add(-riskLookback)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and destination_detail = $2
			  and occurred_at >= $3 and occurred_at <= $4
			  and channel in ('browser_upload', 'ai_prompt', 'ai_response')`,
			actor, destination, since, at).Scan(&n)
	})
	return n, err
}

// PriorChannelEvents counts earlier events from this person on this channel
// within riskLookback. The event being scored is not in the table yet.
func (db *DB) PriorChannelEvents(ctx context.Context, tenantID uuid.UUID, actor, channel string, at time.Time) (int, error) {
	var n int
	since := at.Add(-riskLookback)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and channel = $2
			  and occurred_at >= $3 and occurred_at <= $4`,
			actor, channel, since, at).Scan(&n)
	})
	return n, err
}

// ActorChannelRate returns today's event count on this channel (not including
// an event that has not been inserted yet) and the median of daily counts over
// the previous 14 UTC days. A thin history yields median 0 so scoring fails open.
func (db *DB) ActorChannelRate(ctx context.Context, tenantID uuid.UUID, actor, channel string, at time.Time) (today int, median14d float64, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		dayStart := time.Date(at.UTC().Year(), at.UTC().Month(), at.UTC().Day(), 0, 0, 0, 0, time.UTC)
		if err := tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and channel = $2
			  and occurred_at >= $3 and occurred_at < $4`,
			actor, channel, dayStart, at).Scan(&today); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select count(*)::float8
			from events
			where actor_user = $1 and channel = $2
			  and occurred_at >= $3 and occurred_at < $4
			group by date_trunc('day', occurred_at at time zone 'UTC')
			order by 1`,
			actor, channel, dayStart.AddDate(0, 0, -14), dayStart)
		if err != nil {
			return err
		}
		defer rows.Close()
		var days []float64
		for rows.Next() {
			var c float64
			if err := rows.Scan(&c); err != nil {
				return err
			}
			days = append(days, c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(days) == 0 {
			return nil
		}
		mid := len(days) / 2
		if len(days)%2 == 0 {
			median14d = (days[mid-1] + days[mid]) / 2
		} else {
			median14d = days[mid]
		}
		return nil
	})
	return today, median14d, err
}
