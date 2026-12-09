package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IdempotencyRecord is one stored Idempotency-Key (migration 0590).
type IdempotencyRecord struct {
	RequestHash []byte
	Method      string
	Path        string
	State       string // in_progress | completed
	StatusCode  int
	ContentType string
	Location    string
	Body        []byte
	BodyOmitted bool
	ExpiresAt   time.Time
}

// ClaimIdempotencyKey claims a key for a request, or returns the record
// already holding it.
//
// claimed is true when this request now owns the key and must run and then
// call CompleteIdempotencyKey (or ReleaseIdempotencyKey). When false, rec is
// the live record another request with the same key made: in progress, or
// completed with a response to replay. An expired record is taken over in the
// same statement, so a key reused after 24 hours is simply new again.
func (db *DB) ClaimIdempotencyKey(ctx context.Context, tenantID uuid.UUID, principal, key string,
	hash []byte, method, path string, ttl time.Duration) (claimed bool, rec IdempotencyRecord, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var ok bool
		err := tx.QueryRow(ctx, `
			insert into idempotency_keys (tenant_id, principal, key, request_hash, method, path, expires_at)
			values ($1, $2, $3, $4, $5, $6, now() + $7::interval)
			on conflict (tenant_id, principal, key) do update
				set request_hash = excluded.request_hash, method = excluded.method, path = excluded.path,
				    state = 'in_progress', status_code = null, content_type = '', location = '',
				    body = null, body_omitted = false, created_at = now(), completed_at = null,
				    expires_at = excluded.expires_at
				where idempotency_keys.expires_at < now()
			returning true`,
			tenantID, principal, key, hash, method, path, ttl.String()).Scan(&ok)
		if err == nil {
			claimed = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var status *int
		err = tx.QueryRow(ctx, `
			select request_hash, method, path, state, status_code, content_type, location,
			       coalesce(body, ''::bytea), body_omitted, expires_at
			from idempotency_keys where tenant_id = $1 and principal = $2 and key = $3`,
			tenantID, principal, key).Scan(&rec.RequestHash, &rec.Method, &rec.Path, &rec.State, &status,
			&rec.ContentType, &rec.Location, &rec.Body, &rec.BodyOmitted, &rec.ExpiresAt)
		if status != nil {
			rec.StatusCode = *status
		}
		return err
	})
	return claimed, rec, err
}

// CompleteIdempotencyKey stores the response a claimed request produced.
func (db *DB) CompleteIdempotencyKey(ctx context.Context, tenantID uuid.UUID, principal, key string,
	status int, contentType, location string, body []byte, omitted bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update idempotency_keys
			set state = 'completed', status_code = $4, content_type = $5, location = $6,
			    body = $7, body_omitted = $8, completed_at = now()
			where tenant_id = $1 and principal = $2 and key = $3 and state = 'in_progress'`,
			tenantID, principal, key, status, contentType, location, body, omitted)
		return err
	})
}

// ReleaseIdempotencyKey forgets a claimed key whose request failed on the
// server's side, so the client's retry runs again rather than replaying a 500.
func (db *DB) ReleaseIdempotencyKey(ctx context.Context, tenantID uuid.UUID, principal, key string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			delete from idempotency_keys
			where tenant_id = $1 and principal = $2 and key = $3 and state = 'in_progress'`,
			tenantID, principal, key)
		return err
	})
}

// PurgeExpiredIdempotencyKeys deletes keys past their 24 hours across every
// tenant. Run by the retention sweep; an expired key is already ignored by
// ClaimIdempotencyKey, so this is housekeeping, not correctness.
func (db *DB) PurgeExpiredIdempotencyKeys(ctx context.Context) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from idempotency_keys where expires_at < now()`)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}
