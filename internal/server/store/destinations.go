package store

import (
	"context"
	"sort"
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
// the previous 14 UTC days. Days are by server receive time, not the agent's
// occurred_at, so a skewed endpoint clock cannot move events between days
// (R5). Days with no events count as zero, so a person who uses the channel
// on a few days has median 0 and scoring fails open instead of firing (R5).
// at is the server's receive time for the event being scored.
func (db *DB) ActorChannelRate(ctx context.Context, tenantID uuid.UUID, actor, channel string, at time.Time) (today int, median14d float64, err error) {
	const days = 14
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		dayStart := time.Date(at.UTC().Year(), at.UTC().Month(), at.UTC().Day(), 0, 0, 0, 0, time.UTC)
		if err := tx.QueryRow(ctx, `
			select count(*) from events
			where actor_user = $1 and channel = $2
			  and received_at >= $3 and received_at < $4`,
			actor, channel, dayStart, at).Scan(&today); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select count(*)::float8
			from events
			where actor_user = $1 and channel = $2
			  and received_at >= $3 and received_at < $4
			group by date_trunc('day', received_at at time zone 'UTC')`,
			actor, channel, dayStart.AddDate(0, 0, -days), dayStart)
		if err != nil {
			return err
		}
		defer rows.Close()
		counts := make([]float64, 0, days)
		for rows.Next() {
			var c float64
			if err := rows.Scan(&c); err != nil {
				return err
			}
			counts = append(counts, c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		median14d = medianWithZeroDays(counts, days)
		return nil
	})
	return today, median14d, err
}

// medianWithZeroDays is the median of n daily counts where only the non-zero
// days are given; the rest are zero.
func medianWithZeroDays(nonZero []float64, n int) float64 {
	if n <= 0 || len(nonZero) == 0 {
		return 0
	}
	all := make([]float64, n)
	copy(all[n-min(len(nonZero), n):], nonZero)
	sort.Float64s(all)
	mid := n / 2
	if n%2 == 0 {
		return (all[mid-1] + all[mid]) / 2
	}
	return all[mid]
}
