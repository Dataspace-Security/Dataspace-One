package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SetupCodeLifetime bounds how long an issued first-owner setup code is honoured.
const SetupCodeLifetime = 15 * time.Minute

// ErrSetupCodeAlreadyUsed is returned when a setup code has already been consumed.
var ErrSetupCodeAlreadyUsed = errors.New("store: setup code has already been used")

// ErrNoSoleTenant is returned when a single-tenant deployment has zero or more
// than one tenant.
var ErrNoSoleTenant = errors.New("store: single-tenancy requires exactly one tenant")

// SoleTenant returns the only tenant in a single-tenant deployment.
// Returns ErrNoSoleTenant when the count is not exactly one.
func (db *DB) SoleTenant(ctx context.Context) (Tenant, error) {
	var t Tenant
	var count int
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`select count(*) from tenants where deleted_at is null`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			return ErrNoSoleTenant
		}
		return tx.QueryRow(ctx, `
			select id, slug, name, edition, created_at
			from tenants where deleted_at is null`).
			Scan(&t.ID, &t.Slug, &t.Name, &t.Edition, &t.CreatedAt)
	})
	if errors.Is(err, ErrNoSoleTenant) {
		return Tenant{}, err
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("store: sole tenant: %w", err)
	}
	return t, nil
}

// CreateSetupCode stores a hashed setup code on the tenant row. The plaintext
// is held by the caller only long enough to print it for the operator.
func (db *DB) CreateSetupCode(ctx context.Context, tenantID uuid.UUID, codeHash []byte, now time.Time) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants
			set setup_code_hash = $2,
			    setup_expires_at = $3,
			    setup_used_at   = null
			where id = $1`,
			tenantID, codeHash, now.Add(SetupCodeLifetime))
		return err
	})
	if err != nil {
		return fmt.Errorf("store: create setup code: %w", err)
	}
	return nil
}

// ClaimSetupCode verifies a setup code and marks it consumed. Returns
// ErrSetupCodeAlreadyUsed when already consumed.
func (db *DB) ClaimSetupCode(ctx context.Context, tenantID uuid.UUID, codeHash []byte, now time.Time) error {
	var consumed bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var storedHash []byte
		var expiresAt time.Time
		var usedAt *time.Time
		err := tx.QueryRow(ctx, `
			select setup_code_hash, setup_expires_at, setup_used_at
			from tenants where id = $1 for update`, tenantID).
			Scan(&storedHash, &expiresAt, &usedAt)
		if err != nil {
			return err
		}
		if usedAt != nil {
			consumed = true
			return nil
		}
		if now.After(expiresAt) {
			// Expired: clear it so a fresh code can be issued.
			_, _ = tx.Exec(ctx,
				`update tenants set setup_code_hash = null, setup_expires_at = null where id = $1`, tenantID)
			return ErrSetupCodeAlreadyUsed
		}
		if subtle.ConstantTimeCompare(storedHash, codeHash) != 1 {
			return ErrSetupCodeAlreadyUsed
		}
		_, err = tx.Exec(ctx,
			`update tenants set setup_used_at = $2 where id = $1`, tenantID, now)
		return err
	})
	if consumed {
		return ErrSetupCodeAlreadyUsed
	}
	if err != nil {
		return fmt.Errorf("store: claim setup code: %w", err)
	}
	return nil
}

// HasSetupCode reports whether an unconsumed setup code exists.
func (db *DB) HasSetupCode(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var has bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select setup_code_hash is not null and setup_used_at is null
			       and setup_expires_at > now()
			from tenants where id = $1`, tenantID).Scan(&has)
	})
	if err != nil {
		return false, fmt.Errorf("store: has setup code: %w", err)
	}
	return has, nil
}

// FindAdminByEmail returns the first enabled, non-service-account owner or admin
// matching email in the tenant.
func (db *DB) FindAdminByEmail(ctx context.Context, tenantID uuid.UUID, email string) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role,
			       may_view_evidence, disabled
			from users
			where tenant_id = $1
			  and lower(email) = lower($2)
			  and not is_service_account
			  and not disabled
			  and role in ('owner', 'admin')
			limit 1`, tenantID, email).
			Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role,
				&u.MayViewEvidence, &u.Disabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, fmt.Errorf("store: no enabled owner/admin found with email %q", email)
	}
	if err != nil {
		return User{}, fmt.Errorf("store: find admin by email: %w", err)
	}
	return u, nil
}

// SetupCodeHasher hashes a plaintext setup code for storage.
func SetupCodeHasher(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
