package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// API key usage counters (0222, GC9). One upsert per call into the key's
// row for the hour, made after the response is written, the same
// fire-and-forget shape TouchServiceAccountToken has: a counter that could
// fail a request would be the wrong way round.

// APIUsageClass is how a call was answered, for the counters.
type APIUsageClass int

// The answer classes.
const (
	APIUsageOK APIUsageClass = iota
	APIUsageClientError
	APIUsageRateLimited
	APIUsageServerError
)

// ClassifyAPIStatus maps an HTTP status onto a counter.
func ClassifyAPIStatus(status int) APIUsageClass {
	switch {
	case status == 429:
		return APIUsageRateLimited
	case status >= 500:
		return APIUsageServerError
	case status >= 400:
		return APIUsageClientError
	}
	return APIUsageOK
}

// maxAPIUsageClient bounds, in bytes, the client stored beside a key's usage.
const maxAPIUsageClient = 120

// RecordAPIKeyCall counts one call by a key. client is the caller's
// User-Agent, clipped; it is stored as the key's most recent client.
func (db *DB) RecordAPIKeyCall(ctx context.Context, tenantID, tokenID uuid.UUID, at time.Time, class APIUsageClass, client string) error {
	// The User-Agent is the caller's choice of bytes: invalid UTF-8 or a NUL
	// would make the insert fail and the call go uncounted (final review 2,
	// L-7, the audit C1 class), and a byte cut can split a character into
	// invalid UTF-8 itself. The audit log's sanitiser: storable, cut on a
	// character boundary.
	client = auditText(client, maxAPIUsageClient)
	var ok, ce, rl, se int
	switch class {
	case APIUsageClientError:
		ce = 1
	case APIUsageRateLimited:
		rl = 1
	case APIUsageServerError:
		se = 1
	default:
		ok = 1
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into api_key_usage_hourly
				(tenant_id, token_id, hour, calls, ok, client_errors, rate_limited, server_errors, last_client, last_at)
			values ($1, $2, date_trunc('hour', $3::timestamptz), 1, $4, $5, $6, $7, $8, $3)
			on conflict (tenant_id, token_id, hour) do update set
				calls         = api_key_usage_hourly.calls + 1,
				ok            = api_key_usage_hourly.ok + excluded.ok,
				client_errors = api_key_usage_hourly.client_errors + excluded.client_errors,
				rate_limited  = api_key_usage_hourly.rate_limited + excluded.rate_limited,
				server_errors = api_key_usage_hourly.server_errors + excluded.server_errors,
				last_client   = case when excluded.last_at >= coalesce(api_key_usage_hourly.last_at, excluded.last_at)
				                     then excluded.last_client else api_key_usage_hourly.last_client end,
				last_at       = greatest(api_key_usage_hourly.last_at, excluded.last_at)`,
			tenantID, tokenID, at.UTC(), ok, ce, rl, se, client)
		return err
	})
}

// APIUsageHour is one hour's calls across every key.
type APIUsageHour struct {
	Hour  time.Time `json:"hour"`
	Calls int       `json:"calls"`
}

// APIUsageKey is one key's totals over a window.
type APIUsageKey struct {
	TokenID      uuid.UUID  `json:"key_id"`
	Calls        int        `json:"calls"`
	OK           int        `json:"ok"`
	ClientErrors int        `json:"client_errors"`
	RateLimited  int        `json:"rate_limited"`
	ServerErrors int        `json:"server_errors"`
	LastClient   string     `json:"last_client"`
	LastAt       *time.Time `json:"last_at,omitempty"`
}

// APIUsage is the workspace's key usage since a moment.
type APIUsage struct {
	Hours []APIUsageHour `json:"hours"`
	Keys  []APIUsageKey  `json:"keys"`
}

// APIKeyUsageSince reads the hourly series and the per-key totals from
// since (inclusive, truncated to the hour) to now.
func (db *DB) APIKeyUsageSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (APIUsage, error) {
	out := APIUsage{Hours: []APIUsageHour{}, Keys: []APIUsageKey{}}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select hour, sum(calls)::int from api_key_usage_hourly
			where hour >= date_trunc('hour', $1::timestamptz)
			group by hour order by hour`, since.UTC())
		if err != nil {
			return err
		}
		for rows.Next() {
			var h APIUsageHour
			if err := rows.Scan(&h.Hour, &h.Calls); err != nil {
				rows.Close()
				return err
			}
			out.Hours = append(out.Hours, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			select token_id, sum(calls)::int, sum(ok)::int, sum(client_errors)::int,
			       sum(rate_limited)::int, sum(server_errors)::int,
			       (array_agg(last_client order by last_at desc nulls last))[1],
			       max(last_at)
			from api_key_usage_hourly
			where hour >= date_trunc('hour', $1::timestamptz)
			group by token_id order by 2 desc`, since.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k APIUsageKey
			if err := rows.Scan(&k.TokenID, &k.Calls, &k.OK, &k.ClientErrors, &k.RateLimited,
				&k.ServerErrors, &k.LastClient, &k.LastAt); err != nil {
				return err
			}
			out.Keys = append(out.Keys, k)
		}
		return rows.Err()
	})
	if err != nil {
		return APIUsage{}, fmt.Errorf("store: api key usage: %w", err)
	}
	return out, nil
}

// APIKeyCallsSince is the workspace's total key calls from since.
func (db *DB) APIKeyCallsSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select coalesce(sum(calls), 0) from api_key_usage_hourly
			where hour >= date_trunc('hour', $1::timestamptz)`, since.UTC()).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: api key calls: %w", err)
	}
	return n, nil
}
