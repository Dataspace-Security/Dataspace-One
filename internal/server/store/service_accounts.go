package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrServiceAccountTokenInvalid means a service-account token does not exist,
// has expired, has been revoked, or belongs to a disabled account.
//
// One error for all four, the same reasoning ErrTokenNotUsable gives for
// enrollment tokens: telling an unauthenticated caller which of them applied
// turns the credential check into an oracle for probing token validity.
var ErrServiceAccountTokenInvalid = errors.New("store: service account token is not valid")

// CreateServiceAccount provisions a machine identity: a users row that never
// signs in by session, OIDC, or email code -- only ever by presenting one of
// its own service-account tokens.
//
// A row in `users`, not a parallel table, so every place that already
// resolves "who did this" from a user id -- the audit log, incident
// assignment, RLS -- keeps working with no separate wiring, and it takes the
// same four-value role vocabulary a human account does.
func (db *DB) CreateServiceAccount(ctx context.Context, tenantID uuid.UUID, email, displayName, role string) (User, error) {
	u := User{
		ID: NewID(), TenantID: tenantID, Email: email,
		DisplayName: displayName, Role: role, IsServiceAccount: true,
	}
	if u.Role == "" {
		u.Role = "analyst"
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, is_service_account)
			values ($1, $2, $3, $4, $5, true)`,
			u.ID, u.TenantID, u.Email, u.DisplayName, u.Role)
		return err
	})
	// The address is unique per tenant. Naming one that is taken is the
	// caller's mistake, not a fault: it came back as a 500.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return User{}, ErrUserExists
	}
	if err != nil {
		return User{}, fmt.Errorf("store: create service account: %w", err)
	}
	return u, nil
}

// GetServiceAccount looks up one service account within a tenant, or
// pgx.ErrNoRows -- including when the id names an ordinary human user, which
// must read as "no such service account" rather than finding their row.
func (db *DB) GetServiceAccount(ctx context.Context, tenantID, id uuid.UUID) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role, may_view_evidence, disabled
			from users where id = $1 and is_service_account`, id,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role, &u.MayViewEvidence, &u.Disabled)
	})
	if err != nil {
		return User{}, err
	}
	u.IsServiceAccount = true
	return u, nil
}

// ListServiceAccounts lists a tenant's machine identities. The counterpart to
// ListUsers excluding this same column: the two lists are never the same
// query with a different filter applied at read time, because the compliance
// probes that call ListUsers (internal/server/compliance/probes.go) ask
// questions about standing human access, and a service account answering
// either would skew them silently.
func (db *DB) ListServiceAccounts(ctx context.Context, tenantID uuid.UUID) ([]User, error) {
	var out []User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role, may_view_evidence, disabled
			from users
			where is_service_account
			order by email`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var u User
			if err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName,
				&u.Role, &u.MayViewEvidence, &u.Disabled); err != nil {
				return err
			}
			u.IsServiceAccount = true
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// DisableServiceAccount turns the identity off. Every token it has ever been
// issued stops working immediately -- LookupServiceAccountToken checks the
// same `not disabled` the session lookup does -- without having to find and
// revoke each one individually, which matters when the reason for disabling
// it is that nobody is sure how many of its tokens are still in the wild.
func (db *DB) DisableServiceAccount(ctx context.Context, tenantID, userID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set disabled = true
			where id = $1 and is_service_account and not disabled`, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// ServiceAccountToken is one credential issued to a service account. A
// service account typically holds more than one over its life: rotation
// means minting the replacement before revoking the one it replaces.
type ServiceAccountToken struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	UserID   uuid.UUID
	Label    string
	// ExpiresAt is nil for a key minted with no expiry -- an owner-only
	// choice, see migration 0048. Every token minted before that migration
	// has one.
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedBy  *uuid.UUID
	CreatedAt  time.Time
}

// Usable reports whether a token would be accepted right now. For display
// only, the same caveat EnrollmentToken.Usable carries: authentication
// re-checks the same conditions inside its own query.
func (t ServiceAccountToken) Usable(now time.Time) bool {
	return t.RevokedAt == nil && (t.ExpiresAt == nil || now.Before(*t.ExpiresAt))
}

// CreateServiceAccountToken stores the hash of an already-generated token.
//
// The plaintext never reaches this package: the caller generates it, shows it
// to the operator once, and passes only the hash -- the same split
// CreateEnrollmentToken keeps. The token is unscoped: everything its
// account's role allows.
func (db *DB) CreateServiceAccountToken(ctx context.Context, tenantID, userID uuid.UUID, hash []byte, label string, expiresAt time.Time, createdBy *uuid.UUID) (ServiceAccountToken, error) {
	return db.CreateScopedServiceAccountToken(ctx, tenantID, userID, hash, label, nil, expiresAt, createdBy)
}

// CreateScopedServiceAccountToken is CreateServiceAccountToken with scopes
// (migration 0048's column). Nil or empty is an unscoped token. Which scopes
// a caller may ask for, and on which account, is the API layer's to decide.
func (db *DB) CreateScopedServiceAccountToken(ctx context.Context, tenantID, userID uuid.UUID, hash []byte, label string, scopes []string, expiresAt time.Time, createdBy *uuid.UUID) (ServiceAccountToken, error) {
	if scopes == nil {
		scopes = []string{}
	}
	t := ServiceAccountToken{
		ID: NewID(), TenantID: tenantID, UserID: userID,
		Label: label, ExpiresAt: &expiresAt, CreatedBy: createdBy,
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into service_account_tokens
			    (id, tenant_id, user_id, token_hash, label, scopes, expires_at, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			returning created_at`,
			t.ID, t.TenantID, t.UserID, hash, t.Label, scopes, t.ExpiresAt, t.CreatedBy,
		).Scan(&t.CreatedAt)
	})
	if err != nil {
		return ServiceAccountToken{}, fmt.Errorf("store: create service account token: %w", err)
	}
	return t, nil
}

// ListServiceAccountTokens lists one service account's tokens, newest first.
// Metadata only: there is no query that returns a token's plaintext, because
// none is stored.
func (db *DB) ListServiceAccountTokens(ctx context.Context, tenantID, userID uuid.UUID) ([]ServiceAccountToken, error) {
	var out []ServiceAccountToken
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, user_id, label, expires_at, revoked_at, last_used_at, created_by, created_at
			from service_account_tokens
			where user_id = $1
			order by created_at desc`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var t ServiceAccountToken
			if err := rows.Scan(&t.ID, &t.TenantID, &t.UserID, &t.Label, &t.ExpiresAt,
				&t.RevokedAt, &t.LastUsedAt, &t.CreatedBy, &t.CreatedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeServiceAccountToken takes one token out of use immediately, without
// touching any other token the same service account holds -- the operation
// rotation actually needs.
// RevokeServiceAccountTokenTx revokes the token inside a transaction the
// caller holds, so the revocation and its audit row commit together.
// RevokeServiceAccountToken is the one-transaction form.
func (db *DB) RevokeServiceAccountTokenTx(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID, now time.Time) error {
	tag, err := tx.Exec(ctx, `
		update service_account_tokens set revoked_at = $2
		where id = $1 and revoked_at is null`, tokenID, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) RevokeServiceAccountToken(ctx context.Context, tenantID, tokenID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.RevokeServiceAccountTokenTx(ctx, tx, tokenID, now)
	})
}

// ServiceAccountPrincipal is what a valid service-account token resolves to.
type ServiceAccountPrincipal struct {
	TokenID         uuid.UUID
	TenantID        uuid.UUID
	UserID          uuid.UUID
	Email           string
	Role            string
	MayViewEvidence bool
	// Scopes is what the token may do within what its role allows. Empty
	// is a token minted before scopes existed: everything the role allows.
	Scopes []string
	// MintedBy is the person who minted the token (created_by), nil for a
	// token with none recorded. A change request the token files is that
	// person's for the two-person rule (store.ChangeApproval.RequestedByHuman).
	MintedBy *uuid.UUID
}

// LookupServiceAccountToken resolves a bearer token to a principal.
//
// System-scoped, the same reasoning LookupSession gives: the token does not
// say which tenant it belongs to, resolving it is what establishes that, and
// this is the one cross-tenant read on a service account's way in.
//
// `u.is_service_account` is checked as well as `not u.disabled`, defence in
// depth against a bug that let a human's row ever be looked up through this
// path: a session cookie and a service-account token authenticate the same
// principal shape, and this is what keeps them from becoming interchangeable
// credentials for the same account by accident.
func (db *DB) LookupServiceAccountToken(ctx context.Context, hash []byte, now time.Time) (ServiceAccountPrincipal, error) {
	var p ServiceAccountPrincipal
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.id, t.tenant_id, t.user_id, u.email, u.role, u.may_view_evidence, t.scopes, t.created_by
			from service_account_tokens t
			join users u on u.tenant_id = t.tenant_id and u.id = t.user_id
			join tenants ten on ten.id = t.tenant_id
			where t.token_hash = $1
			  and t.revoked_at is null
			  and (t.expires_at is null or t.expires_at > $2)
			  and u.is_service_account
			  and not u.disabled
			  and ten.deleted_at is null`,
			hash, now,
		).Scan(&p.TokenID, &p.TenantID, &p.UserID, &p.Email, &p.Role, &p.MayViewEvidence, &p.Scopes, &p.MintedBy)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccountPrincipal{}, ErrServiceAccountTokenInvalid
	}
	if err != nil {
		return ServiceAccountPrincipal{}, fmt.Errorf("store: lookup service account token: %w", err)
	}
	return p, nil
}

// TouchServiceAccountToken records use. Best-effort, the same reasoning
// TouchSession gives: a failure here must not fail the request it was
// attached to, and it is what lets an operator tell which integration is
// still using a credential before turning it off.
func (db *DB) TouchServiceAccountToken(ctx context.Context, tenantID, tokenID uuid.UUID, now time.Time) {
	_ = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update service_account_tokens set last_used_at = $2 where id = $1`, tokenID, now)
		return err
	})
}
