package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxOTPAttempts bounds how many wrong codes a single issued code tolerates
// before it is spent. A 6-digit code has a million possibilities; this bound
// is defense in depth against a guesser who got past the request-side rate
// limit, not the primary control -- the primary control is that a code
// expires after OTPLifetime and is never honoured a second time regardless
// of how it was spent.
const MaxOTPAttempts = 5

// OTPLifetime bounds how long an issued code is honoured. Short enough that
// a code forwarded into a chat log or left open in an inbox is not a
// standing credential; long enough that someone reading their email is not
// racing a clock.
const OTPLifetime = 10 * time.Minute

// ErrOTPInvalid covers every reason a code does not verify: wrong, expired,
// already used, too many attempts, or none was ever issued. Never
// distinguished for the caller, the same reason ErrCommandNotFound collapses
// "not found", "not yours", and "already answered" into one outcome -- a
// caller guessing at another user's code should learn nothing about which
// way it failed.
var ErrOTPInvalid = errors.New("store: one-time code is invalid or expired")

// CreateOTP issues a fresh code for a user, replacing whatever was
// outstanding -- the same way requesting a new password reset link
// invalidates the last one. Only the hash is stored; the caller holds the
// plaintext just long enough to email it.
func (db *DB) CreateOTP(ctx context.Context, tenantID, userID uuid.UUID, codeHash []byte, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into login_otps (tenant_id, user_id, code_hash, expires_at, created_at)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, user_id) do update
			set code_hash = excluded.code_hash, expires_at = excluded.expires_at,
			    consumed_at = null, attempts = 0, created_at = excluded.created_at`,
			tenantID, userID, codeHash, now.Add(OTPLifetime), now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: create otp: %w", err)
	}
	return nil
}

// VerifyOTP checks a code and consumes it -- correct or not, or once
// MaxOTPAttempts is reached -- so an issued code can never be tried again
// once it is spent, and two concurrent guesses against it cannot both be
// undercounted: the row is locked for the duration of the check.
func (db *DB) VerifyOTP(ctx context.Context, tenantID, userID uuid.UUID, codeHash []byte, now time.Time) error {
	// InTenant commits iff the callback returns nil and rolls back otherwise
	// -- so the attempts increment below, which must survive a wrong guess,
	// cannot be reported by returning ErrOTPInvalid from inside it; that
	// would roll the increment back along with everything else. The verdict
	// is carried out in this variable instead, and turned into the returned
	// error only once the transaction has actually committed.
	valid := false

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			storedHash []byte
			expiresAt  time.Time
			consumedAt *time.Time
			attempts   int
		)
		err := tx.QueryRow(ctx, `
			select code_hash, expires_at, consumed_at, attempts
			from login_otps
			where tenant_id = $1 and user_id = $2
			for update`, tenantID, userID,
		).Scan(&storedHash, &expiresAt, &consumedAt, &attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // no code was ever issued; valid stays false
		}
		if err != nil {
			return err
		}

		if consumedAt != nil || now.After(expiresAt) || attempts >= MaxOTPAttempts {
			return nil // already spent, expired, or exhausted; nothing to update
		}

		// Constant time: codeHash is a caller-supplied digest of a guess, and
		// comparing it with == would leak how many leading bytes matched to a
		// patient attacker timing responses.
		match := subtle.ConstantTimeCompare(storedHash, codeHash) == 1
		spend := match || attempts+1 >= MaxOTPAttempts

		// consumed_at is already null here -- checked above -- so this simply
		// sets it when the code is being spent by this attempt.
		var consumedArg any
		if spend {
			consumedArg = now
		}
		if _, err := tx.Exec(ctx, `
			update login_otps set attempts = attempts + 1, consumed_at = $3
			where tenant_id = $1 and user_id = $2`,
			tenantID, userID, consumedArg); err != nil {
			return err
		}

		valid = match
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: verify otp: %w", err)
	}
	if !valid {
		return ErrOTPInvalid
	}
	return nil
}
