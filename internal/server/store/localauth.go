package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrInvalidCredentials is returned when email+password verification fails.
var ErrInvalidCredentials = errors.New("store: invalid credentials")

// LocalUser is the local-auth view of a user row.
type LocalUser struct {
	ID              uuid.UUID
	TenantID        uuid.UUID
	Email           string
	DisplayName     string
	Role            string
	PasswordHash    []byte
	MFARequired     string
	MayViewEvidence bool
}

// FindLocalUserByEmail looks up a user by email for local authentication.
func (db *DB) FindLocalUserByEmail(ctx context.Context, tenantID uuid.UUID, email string) (*LocalUser, error) {
	var u LocalUser
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, display_name, role, password_hash, mfa_required, may_view_evidence
			from users
			where tenant_id = $1 and lower(email) = lower($2) and deleted_at is null`,
			tenantID, email,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role, &u.PasswordHash, &u.MFARequired, &u.MayViewEvidence)
	})
	if err != nil {
		return nil, fmt.Errorf("store: find local user: %w", err)
	}
	return &u, nil
}

// UpdatePasswordHash stores a bcrypt hash for a user.
func (db *DB) UpdatePasswordHash(ctx context.Context, tenantID, userID uuid.UUID, hash []byte) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update users set password_hash = $1, updated_at = now() where id = $2`, hash, userID)
		return err
	})
}

// AccountLockout tracks a user's lockout state.
type AccountLockout struct {
	TenantID     uuid.UUID
	UserID       uuid.UUID
	LockedUntil  time.Time
	FailedCount  int
	LastFailedAt time.Time
	CreatedAt    time.Time
}

// RecordFailedLogin increments the failed-login counter for a user.
func (db *DB) RecordFailedLogin(ctx context.Context, tenantID, userID uuid.UUID) (*AccountLockout, error) {
	var lockout AccountLockout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			insert into account_lockouts (tenant_id, user_id, locked_until, failed_count, last_failed_at)
			values ($1, $2, now(), 1, now())
			on conflict (tenant_id, user_id) do update set
				failed_count = account_lockouts.failed_count + 1,
				last_failed_at = now(),
				locked_until = CASE
					WHEN account_lockouts.failed_count + 1 >= 5
					THEN now() + COALESCE(
						CASE account_lockouts.failed_count + 1
							WHEN 5  THEN interval '1 minute'
							WHEN 6  THEN interval '5 minutes'
							WHEN 7  THEN interval '15 minutes'
							WHEN 8  THEN interval '1 hour'
							ELSE interval '4 hours'
						END, interval '1 minute')
					ELSE now()
				END
			returning tenant_id, user_id, locked_until, failed_count, last_failed_at, created_at`,
			tenantID, userID,
		).Scan(&lockout.TenantID, &lockout.UserID, &lockout.LockedUntil,
			&lockout.FailedCount, &lockout.LastFailedAt, &lockout.CreatedAt)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: record failed login: %w", err)
	}
	return &lockout, nil
}

// IsLockedOut checks whether a user is currently locked out.
func (db *DB) IsLockedOut(ctx context.Context, tenantID, userID uuid.UUID) (bool, time.Time, error) {
	var lockedUntil time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select locked_until from account_lockouts
			where tenant_id = $1 and user_id = $2 and locked_until > now()`,
			tenantID, userID,
		).Scan(&lockedUntil)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, time.Time{}, nil
		}
		return false, time.Time{}, fmt.Errorf("store: is locked out: %w", err)
	}
	return true, lockedUntil, nil
}

// RecordFailedMFA increments the authenticator-code counter. Five failures
// start a lock whose length grows with further failures, independently of
// the password counter.
func (db *DB) RecordFailedMFA(ctx context.Context, tenantID, userID uuid.UUID) (*AccountLockout, error) {
	var lockout AccountLockout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			insert into mfa_lockouts (tenant_id, user_id, locked_until, failed_count, last_failed_at)
			values ($1, $2, now(), 1, now())
			on conflict (tenant_id, user_id) do update set
				failed_count = mfa_lockouts.failed_count + 1,
				last_failed_at = now(),
				locked_until = CASE
					WHEN mfa_lockouts.failed_count + 1 >= 5
					THEN now() + COALESCE(
						CASE mfa_lockouts.failed_count + 1
							WHEN 5  THEN interval '1 minute'
							WHEN 6  THEN interval '5 minutes'
							WHEN 7  THEN interval '15 minutes'
							WHEN 8  THEN interval '1 hour'
							ELSE interval '4 hours'
						END, interval '1 minute')
					ELSE now()
				END
			returning tenant_id, user_id, locked_until, failed_count, last_failed_at, created_at`,
			tenantID, userID,
		).Scan(&lockout.TenantID, &lockout.UserID, &lockout.LockedUntil,
			&lockout.FailedCount, &lockout.LastFailedAt, &lockout.CreatedAt)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: record failed mfa: %w", err)
	}
	return &lockout, nil
}

// IsMFALocked reports whether authenticator attempts are locked.
func (db *DB) IsMFALocked(ctx context.Context, tenantID, userID uuid.UUID) (bool, time.Time, error) {
	var lockedUntil time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select locked_until from mfa_lockouts
			where tenant_id = $1 and user_id = $2 and locked_until > now()`,
			tenantID, userID,
		).Scan(&lockedUntil)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, time.Time{}, nil
		}
		return false, time.Time{}, fmt.Errorf("store: is mfa locked: %w", err)
	}
	return true, lockedUntil, nil
}

// ClearMFALockout removes the authenticator lock after a good code or a
// recovery code.
func (db *DB) ClearMFALockout(ctx context.Context, tenantID, userID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from mfa_lockouts where tenant_id = $1 and user_id = $2`,
			tenantID, userID)
		return err
	})
}

// ClearLockout removes a user's lockout.
func (db *DB) ClearLockout(ctx context.Context, tenantID, userID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from account_lockouts where tenant_id = $1 and user_id = $2`,
			tenantID, userID)
		return err
	})
}

// CreateRecoveryCodes generates N recovery codes and stores their hashes.
func (db *DB) CreateRecoveryCodes(ctx context.Context, tenantID, userID uuid.UUID, count int) ([]string, error) {
	codes := make([]string, count)
	hashes := make([][]byte, count)

	for i := 0; i < count; i++ {
		code, err := generateRecoveryCode()
		if err != nil {
			return nil, fmt.Errorf("store: generate recovery code: %w", err)
		}
		codes[i] = code
		hash := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
		hashes[i] = hash[:]
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from user_recovery_codes where tenant_id = $1 and user_id = $2 and used_at is null`,
			tenantID, userID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx,
				`insert into user_recovery_codes (tenant_id, user_id, code_hash) values ($1, $2, $3)`,
				tenantID, userID, h); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: create recovery codes: %w", err)
	}
	return codes, nil
}

// VerifyRecoveryCode checks a recovery code and marks it used if valid.
func (db *DB) VerifyRecoveryCode(ctx context.Context, tenantID, userID uuid.UUID, code string) (bool, error) {
	hash := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	found := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			select id from user_recovery_codes
			where tenant_id = $1 and user_id = $2 and used_at is null and code_hash = $3
			for update`,
			tenantID, userID, hash[:],
		).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update user_recovery_codes set used_at = now() where id = $1`, id)
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("store: verify recovery code: %w", err)
	}
	return found, nil
}

// HasRecoveryCode checks whether a user has any unspent recovery codes.
func (db *DB) HasRecoveryCode(ctx context.Context, tenantID, userID uuid.UUID) (bool, error) {
	var exists bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists(select 1 from user_recovery_codes
				where tenant_id = $1 and user_id = $2 and used_at is null)`,
			tenantID, userID).Scan(&exists)
	})
	if err != nil {
		return false, fmt.Errorf("store: has recovery code: %w", err)
	}
	return exists, nil
}

// RecoveryCodeState is what the settings page may know about a person's own
// recovery codes: how many are left, and whether their last set was revoked
// (0426: codes from before the switch to crypto/rand) with none minted since.
type RecoveryCodeState struct {
	Unused  int  `json:"unused"`
	Revoked bool `json:"revoked"`
}

// RecoveryCodeStateFor reports a user's recovery code state.
func (db *DB) RecoveryCodeStateFor(ctx context.Context, tenantID, userID uuid.UUID) (RecoveryCodeState, error) {
	var st RecoveryCodeState
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) filter (where used_at is null),
			       count(*) filter (where used_at is null) = 0
			         and coalesce(bool_or(revoked_at is not null), false)
			from user_recovery_codes
			where tenant_id = $1 and user_id = $2`,
			tenantID, userID).Scan(&st.Unused, &st.Revoked)
	})
	if err != nil {
		return RecoveryCodeState{}, fmt.Errorf("store: recovery code state: %w", err)
	}
	return st, nil
}

// recoveryCodeLen is 16 symbols from a 32-symbol alphabet: 80 bits, beyond
// offline brute force even of the fast hash they are stored under. (Codes were
// 8 symbols, 40 bits, and clock-seeded until 2026-12-09; 0426 revoked them.)
const recoveryCodeLen = 16

// generateRecoveryCode returns a code from the operating system's secure
// random source, grouped in fours for reading: "ABCD-EFGH-JKLM-NPQR". It was
// drawn from math/rand seeded with the clock, so anyone who knew roughly when
// codes were made could reproduce them. 32 symbols divide 256 evenly, so
// taking each byte modulo 32 is unbiased.
func generateRecoveryCode() (string, error) {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, recoveryCodeLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var out strings.Builder
	for i := range b {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(chars[int(b[i])%len(chars)])
	}
	return out.String(), nil
}

// normalizeRecoveryCode is the form a code is hashed in: upper case, without
// the spaces and hyphens people type or paste with it.
func normalizeRecoveryCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' {
			return -1
		}
		return unicode.ToUpper(r)
	}, strings.TrimSpace(code))
}

// HashRecoveryCode returns the SHA-256 hash of a recovery code.
func HashRecoveryCode(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}

// VerifySetupCode checks a setup code against the stored hash.
func (db *DB) VerifySetupCode(ctx context.Context, tenantID uuid.UUID, code string) (bool, error) {
	hash := sha256.Sum256([]byte(code))
	var found bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var storedHash []byte
		err := tx.QueryRow(ctx, `
			select setup_code_hash from tenants
			where id = $1 and setup_code_hash is not null and setup_used_at is null
			  and setup_expires_at > now()`,
			tenantID,
		).Scan(&storedHash)
		if err != nil {
			return err
		}
		found = subtle.ConstantTimeCompare(hash[:], storedHash) == 1
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("store: verify setup code: %w", err)
	}
	return found, nil
}

// SetSetupCode stores a hashed setup code on the tenant row.
func (db *DB) SetSetupCode(ctx context.Context, tenantID uuid.UUID, codeHash []byte, ttl time.Duration) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants set setup_code_hash = $2, setup_expires_at = now() + $3, setup_used_at = null
			where id = $1`,
			tenantID, codeHash, ttl)
		return err
	})
}

// ConsumeSetupCode marks the setup code as used.
func (db *DB) ConsumeSetupCode(ctx context.Context, tenantID uuid.UUID) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update tenants set setup_used_at = now() where id = $1`, tenantID)
		return err
	})
}
