package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// recordRateLimitUsage is the fixed-window counter every rate limit in this
// codebase is built on: a single atomic upsert against one key. If the
// stored window is still current (started less than `window` ago), the
// count is incremented by `delta` and the window kept; a window that has
// rolled over is reset to `delta` starting now. Racing callers for the same
// key serialise on the row the same way every other counter table in this
// schema does -- there is no separate lock to get wrong.
//
// `delta` is what turns this into two different things depending on the
// caller: RecordLoginAttempt counts *calls* (one sign-in attempt is one
// unit, whatever it contains), and RecordIngestVolume counts *events*
// (one batch of a hundred events is a hundred units) -- the login case
// bounds a rate of tries, and the ingest case bounds a rate of work, and
// conflating them would either let a single giant batch through a limit
// sized for individual attempts or throttle a login endpoint that only
// ever sees one unit per call.
func (db *DB) recordRateLimitUsage(ctx context.Context, key string, window time.Duration, now time.Time, delta int) (int, error) {
	cutoff := now.Add(-window)
	var count int

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into login_rate_limits (key, window_start, attempts)
			values ($1, $2, $4)
			on conflict (key) do update
			set attempts = case when login_rate_limits.window_start > $3
			                     then login_rate_limits.attempts + $4
			                     else $4
			                end,
			    window_start = case when login_rate_limits.window_start > $3
			                         then login_rate_limits.window_start
			                         else $2
			                    end
			returning attempts`,
			key, now, cutoff, delta,
		).Scan(&count)
	})
	if err != nil {
		return 0, fmt.Errorf("store: record rate limit usage: %w", err)
	}
	return count, nil
}

// RecordLoginAttempt records one attempt against a rate-limit bucket and
// reports how many attempts have landed in the current fixed window. The
// caller decides what the key means (today, a client IP scoped to the login
// endpoint) and what to do with the count -- this makes no policy decision
// of its own, the same separation SetWorkingHours' validation and its
// handler's shape checks draw for the opposite reason: one place owns the
// number, the caller owns what it means.
func (db *DB) RecordLoginAttempt(ctx context.Context, key string, window time.Duration, now time.Time) (int, error) {
	return db.recordRateLimitUsage(ctx, key, window, now, 1)
}

// RateLimitUsage reports a bucket's count in its current window without adding
// to it, for a caller that wants to refuse on the count and only record
// something later (agentapi's recovery throttle counts successes, not tries).
func (db *DB) RateLimitUsage(ctx context.Context, key string, window time.Duration, now time.Time) (int, error) {
	return db.recordRateLimitUsage(ctx, key, window, now, 0)
}

// RecordIngestVolume records one tenant's batch against its own rolling
// budget and reports the running total for the current window -- the
// per-tenant ingest rate limit ADR-0003 named as the mitigation for a noisy
// tenant sharing a database with everyone else, and which nothing enforced
// until this existed. Keyed on the tenant id alone: the concern is
// aggregate load on shared infrastructure, not any one device's behaviour,
// so every device in a tenant draws from the same budget.
func (db *DB) RecordIngestVolume(ctx context.Context, tenantID uuid.UUID, window time.Duration, now time.Time, events int) (int, error) {
	return db.recordRateLimitUsage(ctx, "ingest:"+tenantID.String(), window, now, events)
}
