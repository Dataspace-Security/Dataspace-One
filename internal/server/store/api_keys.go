package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrAPIKeyAccountMismatch means a key name already belongs to a service
// account whose role does not match the role the new key's scopes need, or
// one that has been disabled. The caller picks another name: silently
// widening an existing account's role would also widen every other key it
// holds, and silently re-enabling a disabled one would undo the kill switch
// an operator pulled on purpose.
var ErrAPIKeyAccountMismatch = errors.New("store: api key name is held by a service account with a different role or a disabled one")

// APIKey is one scoped service-account token, read together with the
// account it belongs to -- the row the Developers page lists.
//
// Not a separate table. An API key *is* a service_account_tokens row with
// scopes (migration 0048); this type exists so the console can show one
// list of every programmatic credential the tenant holds without a second
// query per row for the account's name.
type APIKey struct {
	ID               uuid.UUID
	TenantID         uuid.UUID
	ServiceAccountID uuid.UUID
	// Name is the token's label, falling back to the account's display name
	// and then its email for a token minted before labels were routine.
	Name string
	// Prefix is the first eight characters after dsdlp_sat_, or "" for a
	// token minted before migration 0048 stored one.
	Prefix string
	// Scopes is empty for a legacy token: everything its role allows.
	Scopes     []string
	Role       string
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedBy  *uuid.UUID
	CreatedAt  time.Time
}

// Usable reports whether the key would be accepted right now; display only,
// the same caveat ServiceAccountToken.Usable carries.
func (k APIKey) Usable(now time.Time) bool {
	return k.RevokedAt == nil && (k.ExpiresAt == nil || now.Before(*k.ExpiresAt))
}

// EnsureAPIKeyAccount returns the service account that holds keys named
// `name`, creating it when there is none.
//
// One account per key name rather than one shared account for every key:
// the audit log records the service account as the actor, and "splunk-pull
// resolved this incident" is an answer where "api-keys did" is not. Email
// is the identity column `users` is unique on, so the key's name is folded
// into one; the display name keeps it readable on the Settings page's
// service-account list, which shows these accounts like any other.
//
// Reuse is strict on purpose -- see ErrAPIKeyAccountMismatch.
// EnsureAPIKeyAccountTx resolves or creates the service-account user inside a
// transaction the caller holds, so the account and the audit row that records
// it commit together. EnsureAPIKeyAccount is the one-transaction form.
func (db *DB) EnsureAPIKeyAccountTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, name, email, role string) (User, error) {
	var u User
	err := tx.QueryRow(ctx, `
		select id, role, disabled
		from users
		where email = $1 and is_service_account`, email,
	).Scan(&u.ID, &u.Role, &u.Disabled)
	switch {
	case err == nil:
		if u.Disabled || u.Role != role {
			return User{}, ErrAPIKeyAccountMismatch
		}
	case errors.Is(err, pgx.ErrNoRows):
		u = User{ID: NewID(), Role: role}
		if _, err = tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, is_service_account)
			values ($1, $2, $3, $4, $5, true)`,
			u.ID, tenantID, email, name, role); err != nil {
			return User{}, fmt.Errorf("store: ensure api key account: %w", err)
		}
	default:
		return User{}, err
	}
	u.TenantID, u.Email, u.DisplayName, u.IsServiceAccount = tenantID, email, name, true
	return u, nil
}

func (db *DB) EnsureAPIKeyAccount(ctx context.Context, tenantID uuid.UUID, name, email, role string) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		u, err = db.EnsureAPIKeyAccountTx(ctx, tx, tenantID, name, email, role)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// CreateAPIKey stores the hash of an already-generated token with its scopes
// and display prefix. The plaintext never reaches this package, the same
// split CreateServiceAccountToken keeps. A nil expiresAt is "never"; the API
// layer owns who may ask for that.
// CreateAPIKeyTx mints the token inside a transaction the caller holds, so
// the credential and the audit row that records it commit together.
// CreateAPIKey is the one-transaction form.
func (db *DB) CreateAPIKeyTx(ctx context.Context, tx pgx.Tx, tenantID, userID uuid.UUID, hash []byte, name, prefix string, scopes []string, expiresAt *time.Time, createdBy *uuid.UUID) (APIKey, error) {
	if scopes == nil {
		scopes = []string{}
	}
	k := APIKey{
		ID: NewID(), TenantID: tenantID, ServiceAccountID: userID,
		Name: name, Prefix: prefix, Scopes: scopes, ExpiresAt: expiresAt, CreatedBy: createdBy,
	}
	if err := tx.QueryRow(ctx, `
		insert into service_account_tokens
		    (id, tenant_id, user_id, token_hash, label, prefix, scopes, expires_at, created_by)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		returning created_at`,
		k.ID, k.TenantID, k.ServiceAccountID, hash, k.Name, k.Prefix, k.Scopes, k.ExpiresAt, k.CreatedBy,
	).Scan(&k.CreatedAt); err != nil {
		return APIKey{}, fmt.Errorf("store: create api key: %w", err)
	}
	return k, nil
}

func (db *DB) CreateAPIKey(ctx context.Context, tenantID, userID uuid.UUID, hash []byte, name, prefix string, scopes []string, expiresAt *time.Time, createdBy *uuid.UUID) (APIKey, error) {
	var k APIKey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		k, err = db.CreateAPIKeyTx(ctx, tx, tenantID, userID, hash, name, prefix, scopes, expiresAt, createdBy)
		return err
	})
	if err != nil {
		return APIKey{}, err
	}
	return k, nil
}

// GetAPIKey reads one key by token id, or pgx.ErrNoRows.
func (db *DB) GetAPIKey(ctx context.Context, tenantID, id uuid.UUID) (APIKey, error) {
	var k APIKey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, apiKeySelect+` where t.id = $1`, id).Scan(apiKeyDest(&k)...)
	})
	return k, err
}

// ListAPIKeys lists every service-account token in the tenant, newest first,
// with the account each belongs to. Every token, not only scoped ones: a
// legacy unscoped token is a programmatic credential too, and a page that
// hid it would be the one place an operator looked and did not find it.
func (db *DB) ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]APIKey, error) {
	var out []APIKey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Access tokens an OAuth client minted (0535) are the client's,
		// listed on its row; they are not keys anyone created.
		rows, err := tx.Query(ctx, apiKeySelect+` where t.oauth_client_id is null order by t.created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k APIKey
			if err := rows.Scan(apiKeyDest(&k)...); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

const apiKeySelect = `
	select t.id, t.tenant_id, t.user_id,
	       coalesce(nullif(t.label, ''), nullif(u.display_name, ''), u.email),
	       t.prefix, t.scopes, u.role,
	       t.expires_at, t.revoked_at, t.last_used_at, t.created_by, t.created_at
	from service_account_tokens t
	join users u on u.tenant_id = t.tenant_id and u.id = t.user_id`

func apiKeyDest(k *APIKey) []any {
	return []any{&k.ID, &k.TenantID, &k.ServiceAccountID, &k.Name, &k.Prefix, &k.Scopes, &k.Role,
		&k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedBy, &k.CreatedAt}
}
