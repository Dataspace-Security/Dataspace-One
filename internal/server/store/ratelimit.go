package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RecordLoginAttempt records one attempt against a rate-limit bucket and
// reports how many attempts have landed in the current fixed window. The
// caller decides what the key means (today, a client IP scoped to the login
// endpoint) and what to do with the count -- this makes no policy decision
// of its own, the same separation SetWorkingHours' validation and its
// handler's shape checks draw for the opposite reason: one place owns the
// number, the caller owns what it means.
//
// A single atomic upsert: if the stored window is still current (started
// less than `window` ago), the count is incremented and the window kept; a
// window that has rolled over is reset to one attempt starting now. Racing
// callers for the same key serialise on the row the same way every other
// counter table in this schema does -- there is no separate lock to get
// wrong.
func (db *DB) RecordLoginAttempt(ctx context.Context, key string, window time.Duration, now time.Time) (int, error) {
	cutoff := now.Add(-window)
	var attempts int

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into login_rate_limits (key, window_start, attempts)
			values ($1, $2, 1)
			on conflict (key) do update
			set attempts = case when login_rate_limits.window_start > $3
			                     then login_rate_limits.attempts + 1
			                     else 1
			                end,
			    window_start = case when login_rate_limits.window_start > $3
			                         then login_rate_limits.window_start
			                         else $2
			                    end
			returning attempts`,
			key, now, cutoff,
		).Scan(&attempts)
	})
	if err != nil {
		return 0, fmt.Errorf("store: record login attempt: %w", err)
	}
	return attempts, nil
}
