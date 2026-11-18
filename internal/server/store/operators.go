package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The platform operator's sign-in: an emailed code, then a session. Which
// addresses are operators is a server setting, checked by the caller before it
// asks this file for a code; nothing here decides who may sign in.

// OperatorSessionLifetime is shorter than a console session. An operator can
// change any tenant's plan, prices and access, so a laptop left open should not
// hold that overnight.
const OperatorSessionLifetime = 4 * time.Hour

// ErrOperatorSessionInvalid is a cookie that names no live operator session.
var ErrOperatorSessionInvalid = errors.New("store: operator session is not valid")

// NewOperatorCode returns a six-digit code and the hash to store. Sampled
// uniformly, as the tenant sign-in's is.
func NewOperatorCode() (code string, hash []byte, err error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", nil, fmt.Errorf("store: operator code: %w", err)
	}
	code = fmt.Sprintf("%06d", n.Int64())
	return code, HashOperatorCode(code), nil
}

// HashOperatorCode is the digest stored for a code. A different prefix from the
// tenant sign-in's, so a hash from one table is never valid in the other.
func HashOperatorCode(code string) []byte {
	sum := sha256.Sum256([]byte("dlp-operator-otp:" + code))
	return sum[:]
}

// CreateOperatorCode stores a fresh code for an address, replacing any earlier
// one, so only the newest issued code is honoured.
func (db *DB) CreateOperatorCode(ctx context.Context, email string, codeHash []byte, now time.Time) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into operator_login_codes (email, code_hash, expires_at, created_at)
			values ($1, $2, $3, $4)
			on conflict (email) do update
			set code_hash = excluded.code_hash, expires_at = excluded.expires_at,
			    consumed_at = null, attempts = 0, created_at = excluded.created_at`,
			email, codeHash, now.Add(OTPLifetime), now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: create operator code: %w", err)
	}
	return nil
}

// VerifyOperatorCode checks and spends a code, with the tenant sign-in's rules:
// at most MaxOTPAttempts guesses, spent by the right answer or the last wrong
// one, never honoured twice. ErrOTPInvalid for every failure alike.
func (db *DB) VerifyOperatorCode(ctx context.Context, email string, codeHash []byte, now time.Time) error {
	valid := false
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var (
			stored     []byte
			expiresAt  time.Time
			consumedAt *time.Time
			attempts   int
		)
		err := tx.QueryRow(ctx, `
			select code_hash, expires_at, consumed_at, attempts
			from operator_login_codes where email = $1 for update`, email,
		).Scan(&stored, &expiresAt, &consumedAt, &attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if consumedAt != nil || now.After(expiresAt) || attempts >= MaxOTPAttempts {
			return nil
		}
		match := subtle.ConstantTimeCompare(stored, codeHash) == 1
		var consumed any
		if match || attempts+1 >= MaxOTPAttempts {
			consumed = now
		}
		if _, err := tx.Exec(ctx, `
			update operator_login_codes set attempts = attempts + 1, consumed_at = $2
			where email = $1`, email, consumed); err != nil {
			return err
		}
		valid = match
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: verify operator code: %w", err)
	}
	if !valid {
		return ErrOTPInvalid
	}
	return nil
}

// OperatorSession is a signed-in operator.
type OperatorSession struct {
	ID        uuid.UUID
	Email     string
	ExpiresAt time.Time
}

// CreateOperatorSession issues a session and returns the cookie value.
func (db *DB) CreateOperatorSession(ctx context.Context, email, userAgent, ip string, now time.Time) (OperatorSession, string, error) {
	token, hash, err := NewSessionToken()
	if err != nil {
		return OperatorSession{}, "", err
	}
	s := OperatorSession{ID: NewID(), Email: email, ExpiresAt: now.Add(OperatorSessionLifetime)}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into operator_sessions (id, token_hash, email, expires_at, user_agent, ip)
			values ($1, $2, $3, $4, $5, $6)`,
			s.ID, hashOperatorToken(hash), s.Email, s.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64))
		return err
	})
	if err != nil {
		return OperatorSession{}, "", fmt.Errorf("store: create operator session: %w", err)
	}
	return s, token, nil
}

// hashOperatorToken domain-separates the stored hash from a tenant session's, so
// a tenant session cookie can never resolve to an operator session.
func hashOperatorToken(sessionHash []byte) []byte {
	sum := sha256.Sum256(append([]byte("dlp-operator-session:"), sessionHash...))
	return sum[:]
}

// LookupOperatorSession resolves a cookie to a live session, and notes that it
// was used.
func (db *DB) LookupOperatorSession(ctx context.Context, token string, now time.Time) (OperatorSession, error) {
	var s OperatorSession
	hash := hashOperatorToken(HashSessionToken(token))
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			update operator_sessions set last_seen_at = $2
			where token_hash = $1 and revoked_at is null and expires_at > $2
			returning id, email, expires_at`, hash, now).Scan(&s.ID, &s.Email, &s.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorSessionInvalid
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrOperatorSessionInvalid) {
			return OperatorSession{}, err
		}
		return OperatorSession{}, fmt.Errorf("store: lookup operator session: %w", err)
	}
	return s, nil
}

// RevokeOperatorSession ends a session (sign-out).
func (db *DB) RevokeOperatorSession(ctx context.Context, id uuid.UUID, now time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update operator_sessions set revoked_at = $2 where id = $1 and revoked_at is null`, id, now)
		return err
	})
}
