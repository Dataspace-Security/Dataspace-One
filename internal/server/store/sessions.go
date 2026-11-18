package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SessionLifetime is how long a console session lasts before re-authentication.
//
// Eight hours: a working day. Long enough that an analyst is not logged out
// mid-investigation, short enough that a laptop left open overnight is not a
// standing session into a security console.
const SessionLifetime = 8 * time.Hour

var ErrSessionInvalid = errors.New("store: session is not valid")

// Session is an authenticated console session.
type Session struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	UserID     uuid.UUID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
	// UserAgent and IP are recorded at login for the session list, never for
	// authorisation -- the same reasoning clientIP's own doc comment gives.
	// Only ListSessions populates them; CreateSession's own return value
	// leaves them zero, since the caller already has what it just sent.
	UserAgent string
	IP        string
}

// NewSessionToken returns a cookie value and the hash to store.
func NewSessionToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("store: generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashSessionToken(token), nil
}

func HashSessionToken(token string) []byte {
	sum := sha256.Sum256([]byte("dlp-session:" + token))
	return sum[:]
}

// CreateSession issues a session for an authenticated user.
func (db *DB) CreateSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time) (Session, string, error) {
	return db.createSession(ctx, tenantID, userID, userAgent, ip, now, SessionLifetime)
}

// createSession is CreateSession with the lifetime chosen by the caller.
func (db *DB) createSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time, lifetime time.Duration) (Session, string, error) {
	token, hash, err := NewSessionToken()
	if err != nil {
		return Session{}, "", err
	}

	s := Session{
		ID: NewID(), TenantID: tenantID, UserID: userID,
		ExpiresAt: now.Add(lifetime),
	}

	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into sessions (id, tenant_id, user_id, token_hash, expires_at, user_agent, ip)
			values ($1, $2, $3, $4, $5, $6, $7)
			returning created_at, last_seen_at`,
			s.ID, s.TenantID, s.UserID, hash, s.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64),
		).Scan(&s.CreatedAt, &s.LastSeenAt)
	})
	if err != nil {
		return Session{}, "", fmt.Errorf("store: create session: %w", err)
	}
	return s, token, nil
}

// SessionPrincipal is what a valid session resolves to.
type SessionPrincipal struct {
	SessionID       uuid.UUID
	TenantID        uuid.UUID
	UserID          uuid.UUID
	Email           string
	Role            string
	MayViewEvidence bool
	ExpiresAt       time.Time
	// BreakGlass marks a session issued through the SSO recovery code --
	// see CreateBreakGlassSession.
	BreakGlass bool
}

// LookupSession resolves a cookie value to a principal.
//
// System-scoped: a session cookie does not say which tenant it belongs to --
// that is what looking it up establishes. This is the console's equivalent of
// resolving a device certificate to a tenant, and like that path it is the only
// cross-tenant read on the way in.
//
// The user's current role is read here rather than being copied into the
// session at login, so revoking someone's admin rights takes effect on their
// next request instead of whenever their session happens to expire.
func (db *DB) LookupSession(ctx context.Context, token string, now time.Time) (SessionPrincipal, error) {
	var p SessionPrincipal

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select s.id, s.tenant_id, s.user_id, u.email, u.role, u.may_view_evidence, s.expires_at,
			       s.break_glass
			from sessions s
			join users u on u.tenant_id = s.tenant_id and u.id = s.user_id
			join tenants t on t.id = s.tenant_id
			where s.token_hash = $1
			  and s.revoked_at is null
			  and s.expires_at > $2
			  and not u.disabled
			  and t.deleted_at is null`,
			HashSessionToken(token), now,
		).Scan(&p.SessionID, &p.TenantID, &p.UserID, &p.Email, &p.Role,
			&p.MayViewEvidence, &p.ExpiresAt, &p.BreakGlass)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionPrincipal{}, ErrSessionInvalid
	}
	if err != nil {
		return SessionPrincipal{}, fmt.Errorf("store: lookup session: %w", err)
	}
	return p, nil
}

// TouchSession records activity. Best-effort: a failure here must not fail the
// request it was attached to.
func (db *DB) TouchSession(ctx context.Context, tenantID, sessionID uuid.UUID, now time.Time) {
	_ = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update sessions set last_seen_at = $2 where id = $1`, sessionID, now)
		return err
	})
}

// RevokeSession ends one session.
func (db *DB) RevokeSession(ctx context.Context, tenantID, sessionID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update sessions set revoked_at = $2 where id = $1 and revoked_at is null`,
			sessionID, now)
		return err
	})
}

// ListSessions returns one user's own still-valid sessions, most recently
// created first -- what sessions_user_idx (tenant_id, user_id, created_at
// desc) exists for. "You are also signed in on Chrome/Windows from
// 10.1.2.3, last active 2 hours ago" is the fact this answers, and the one
// a user notices something is wrong from.
func (db *DB) ListSessions(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) ([]Session, error) {
	var out []Session
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, user_id, created_at, expires_at, last_seen_at,
			       coalesce(user_agent, ''), coalesce(ip, '')
			from sessions
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3
			order by created_at desc`, tenantID, userID, now)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var s Session
			if err := rows.Scan(&s.ID, &s.TenantID, &s.UserID, &s.CreatedAt,
				&s.ExpiresAt, &s.LastSeenAt, &s.UserAgent, &s.IP); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	return out, nil
}

// RevokeUserSession ends one of a user's own sessions.
//
// Scoped by user_id as well as tenant_id, unlike RevokeSession -- that one
// is the sign-out path for a session's own owner acting on itself
// (handleDeleteSession, given p.SessionID) and never takes an id from the
// request body, so the extra scoping was never needed there. This one does
// take a session id the caller chose, from a list of sessions that could
// belong to any user in the tenant if the check were missing: without
// user_id in the WHERE, one user could end a colleague's session by id
// alone. ErrSessionInvalid covers "no such session," "already ended," and
// "somebody else's session" identically, the same account-enumeration-safe
// shape ErrApprovalNotFound already gives a forged or repeated approval id.
func (db *DB) RevokeUserSession(ctx context.Context, tenantID, userID, sessionID uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`update sessions set revoked_at = $4
			 where id = $1 and tenant_id = $2 and user_id = $3 and revoked_at is null`,
			sessionID, tenantID, userID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSessionInvalid
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrSessionInvalid) {
		return fmt.Errorf("store: revoke user session: %w", err)
	}
	return err
}

// DeleteExpiredSessions is the retention sweep. Cross-tenant, like the
// quarantine sweep, and safe to run on every replica.
func (db *DB) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from sessions where expires_at < $1`, before)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	return n, err
}

func nullableTruncated(s string, n int) any {
	if s == "" {
		return nil
	}
	if len(s) > n {
		s = s[:n]
	}
	return s
}
