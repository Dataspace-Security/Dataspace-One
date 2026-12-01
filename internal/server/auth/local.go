package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// ErrLockedOut is returned when a user's account is locked.
var ErrLockedOut = errors.New("auth: account is locked out")

// PasswordHasher validates a candidate password against a stored hash.
type PasswordHasher interface {
	Hash(password string) ([]byte, error)
	Compare(hash, password string) error
}

// bcryptHasher wraps bcrypt operations.
type bcryptHasher struct{}

func (b *bcryptHasher) Hash(password string) ([]byte, error) {
	return bcryptGenerateHash(password)
}

func (b *bcryptHasher) Compare(hash, password string) error {
	return bcryptCompareHash(hash, password)
}

// NewPasswordHasher returns a bcrypt-based PasswordHasher.
func NewPasswordHasher() PasswordHasher {
	return &bcryptHasher{}
}

// bcryptGenerateHash returns a bcrypt hash of the password.
func bcryptGenerateHash(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

// bcryptCompareHash returns nil if the hash matches the password.
func bcryptCompareHash(hash, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

// LocalAccount holds the identity fields for a locally authenticated user.
type LocalAccount struct {
	Email           string
	TenantID        uuid.UUID
	Role            string
	MFARequired     bool
	MayViewEvidence bool
}

// LocalVerifier authenticates users against local email+password credentials.
// Only active on private (on-prem) deployments.
type LocalVerifier struct {
	db     *store.DB
	hasher PasswordHasher
}

func NewLocalVerifier(db *store.DB, hasher PasswordHasher) *LocalVerifier {
	if hasher == nil {
		hasher = NewPasswordHasher()
	}
	return &LocalVerifier{db: db, hasher: hasher}
}

// Verify authenticates a user by email+password. On success returns a
// tenancy.Principal; on failure returns an error. Lockout is checked before
// password comparison, so a locked account never reveals whether the password
// was correct.
func (v *LocalVerifier) Verify(ctx context.Context, email, password string) (tenancy.Principal, error) {
	// The private edition has one tenant: resolve it.
	tenant, err := v.db.SoleTenant(ctx)
	if err != nil {
		return tenancy.Principal{}, fmt.Errorf("auth: resolve tenant: %w", err)
	}
	// Guard: this path is only wired on private installs.
	if tenant.Edition != "private" {
		return tenancy.Principal{}, ErrUnauthenticated
	}

	user, err := v.db.FindLocalUserByEmail(ctx, tenant.ID, email)
	if err != nil {
		return tenancy.Principal{}, ErrUnauthenticated
	}
	if user.PasswordHash == nil || len(user.PasswordHash) == 0 {
		return tenancy.Principal{}, store.ErrInvalidCredentials
	}

	// Check lockout before touching the password.
	if locked, until, err := v.db.IsLockedOut(ctx, tenant.ID, user.ID); err != nil {
		return tenancy.Principal{}, fmt.Errorf("auth: lockout check: %w", err)
	} else if locked {
		return tenancy.Principal{}, fmt.Errorf("%w: locked until %v", ErrLockedOut, until)
	}

	// Verify password.
	if err := v.hasher.Compare(string(user.PasswordHash), password); err != nil {
		// Record failure.
		_, _ = v.db.RecordFailedLogin(ctx, tenant.ID, user.ID)
		return tenancy.Principal{}, store.ErrInvalidCredentials
	}

	// Success: clear lockout.
	if err := v.db.ClearLockout(ctx, tenant.ID, user.ID); err != nil {
		return tenancy.Principal{}, fmt.Errorf("auth: clear lockout: %w", err)
	}

	mfaRequired := user.MFARequired != "off"
	return tenancy.Principal{
		UserID:          user.ID,
		TenantID:        user.TenantID,
		Email:           user.Email,
		Role:            user.Role,
		MayViewEvidence: user.MayViewEvidence,
		MFARequired:     mfaRequired,
	}, nil
}

// VerifyRecoveryCode authenticates with a recovery code.
func (v *LocalVerifier) VerifyRecoveryCode(ctx context.Context, tenantID uuid.UUID, email, code string) (tenancy.Principal, error) {
	user, err := v.db.FindLocalUserByEmail(ctx, tenantID, email)
	if err != nil {
		return tenancy.Principal{}, ErrUnauthenticated
	}

	valid, err := v.db.VerifyRecoveryCode(ctx, tenantID, user.ID, code)
	if err != nil {
		return tenancy.Principal{}, fmt.Errorf("auth: verify recovery code: %w", err)
	}
	if !valid {
		// Record as a failed attempt for lockout purposes.
		_, _ = v.db.RecordFailedLogin(ctx, tenantID, user.ID)
		return tenancy.Principal{}, store.ErrInvalidCredentials
	}

	_ = v.db.ClearLockout(ctx, tenantID, user.ID)
	_ = v.db.ClearMFALockout(ctx, tenantID, user.ID)

	return tenancy.Principal{
		UserID:          user.ID,
		TenantID:        user.TenantID,
		Email:           user.Email,
		Role:            user.Role,
		MayViewEvidence: user.MayViewEvidence,
	}, nil
}

// GenerateRecoveryCodes creates N recovery codes for a user.
func (v *LocalVerifier) GenerateRecoveryCodes(ctx context.Context, tenantID, userID uuid.UUID, count int) ([]string, error) {
	codes, err := v.db.CreateRecoveryCodes(ctx, tenantID, userID, count)
	if err != nil {
		return nil, fmt.Errorf("auth: generate recovery codes: %w", err)
	}
	return codes, nil
}
