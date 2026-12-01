package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrNoOIDCConfig = errors.New("store: tenant has no identity provider configured")

// OIDCConfig is a tenant's identity provider.
type OIDCConfig struct {
	TenantID       uuid.UUID
	Issuer         string
	ClientID       string
	ClientSecret   []byte // sealed
	AllowedDomains []string
	ProvisionUsers bool
	DefaultRole    string
	GroupRoleMap   map[string]string
	EnforceIDPMFA  bool
	UpdatedAt      time.Time
}

// DomainAllowed reports whether an email may sign in.
//
// An empty list means the IdP's judgement is enough. A populated list is how a
// tenant whose directory also holds contractors keeps them out of the console.
func (c OIDCConfig) DomainAllowed(email string) bool {
	if len(c.AllowedDomains) == 0 {
		return true
	}
	_, domain, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok {
		return false
	}
	for _, allowed := range c.AllowedDomains {
		if strings.EqualFold(strings.TrimSpace(allowed), domain) {
			return true
		}
	}
	return false
}

// PutOIDCConfig stores or replaces a tenant's identity provider.
func (db *DB) PutOIDCConfig(ctx context.Context, cfg OIDCConfig) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return putOIDCConfigTx(ctx, tx, cfg)
	})
	if err != nil {
		return fmt.Errorf("store: put oidc config: %w", err)
	}
	return nil
}

// PutOIDCConfigWithRecoveryCode saves the configuration, stores the owner's
// new recovery code and closes any email-code fallback, in ONE transaction.
// A sign-in save rotates the recovery code; done as separate writes, a
// failure after the first left the new IdP live while the owner got a 500
// and no code -- and the old code already spent. All or nothing now.
func (db *DB) PutOIDCConfigWithRecoveryCode(ctx context.Context, cfg OIDCConfig, createdBy uuid.UUID, codeHash []byte) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := putOIDCConfigTx(ctx, tx, cfg); err != nil {
			return err
		}
		if err := setSignInRecoveryCodeTx(ctx, tx, cfg.TenantID, createdBy, codeHash); err != nil {
			return err
		}
		return closeOTPFallbackTx(ctx, tx, cfg.TenantID)
	})
	if err != nil {
		return fmt.Errorf("store: put oidc config: %w", err)
	}
	return nil
}

// DeleteOIDCConfig removes a tenant's identity provider, reporting whether
// there was one. Sign-in falls back to email codes, passkeys and SAML.
func (db *DB) DeleteOIDCConfig(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var removed bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from tenant_oidc where tenant_id = $1`, tenantID)
		removed = tag.RowsAffected() > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: delete oidc config: %w", err)
	}
	return removed, nil
}

func putOIDCConfigTx(ctx context.Context, tx pgx.Tx, cfg OIDCConfig) error {
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "analyst"
	}
	if cfg.AllowedDomains == nil {
		cfg.AllowedDomains = []string{}
	}
	if cfg.GroupRoleMap == nil {
		cfg.GroupRoleMap = map[string]string{}
	}
	// An empty map is {} , not NULL. The column is jsonb not null (0345).
	groupRoleMapJSON, _ := json.Marshal(cfg.GroupRoleMap)
	_, err := tx.Exec(ctx, `
		insert into tenant_oidc (tenant_id, issuer, client_id, client_secret,
		                         allowed_domains, provision_users, default_role,
		                         group_role_map, enforce_idp_mfa)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		on conflict (tenant_id) do update
		set issuer = excluded.issuer,
		    client_id = excluded.client_id,
		    client_secret = excluded.client_secret,
		    allowed_domains = excluded.allowed_domains,
		    provision_users = excluded.provision_users,
		    default_role = excluded.default_role,
		    group_role_map = excluded.group_role_map,
		    enforce_idp_mfa = excluded.enforce_idp_mfa,
		    updated_at = now()`,
		cfg.TenantID, cfg.Issuer, cfg.ClientID, cfg.ClientSecret,
		cfg.AllowedDomains, cfg.ProvisionUsers, cfg.DefaultRole,
		groupRoleMapJSON, cfg.EnforceIDPMFA)
	return err
}

// OIDCConfigBySlug resolves a tenant slug to its identity provider.
//
// System-scoped because this runs before anyone is authenticated -- it is what
// decides which tenant the sign-in belongs to. The slug comes from the URL, so
// this is the one place a tenant identifier arrives from outside; it selects a
// configuration and nothing more, and every later step is bound to whatever it
// returned.
func (db *DB) OIDCConfigBySlug(ctx context.Context, slug string) (OIDCConfig, error) {
	var cfg OIDCConfig
	var groupRoleMapRaw json.RawMessage
	var enforceMFA *bool

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select o.tenant_id, o.issuer, o.client_id, o.client_secret,
			       o.allowed_domains, o.provision_users, o.default_role,
			       o.group_role_map, o.enforce_idp_mfa, o.updated_at
			from tenant_oidc o
			join tenants t on t.id = o.tenant_id
			where t.slug = $1 and t.deleted_at is null`, slug,
		).Scan(&cfg.TenantID, &cfg.Issuer, &cfg.ClientID, &cfg.ClientSecret,
			&cfg.AllowedDomains, &cfg.ProvisionUsers, &cfg.DefaultRole,
			&groupRoleMapRaw, &enforceMFA, &cfg.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCConfig{}, ErrNoOIDCConfig
	}
	if err != nil {
		return OIDCConfig{}, fmt.Errorf("store: read oidc config: %w", err)
	}
	if len(groupRoleMapRaw) > 0 && string(groupRoleMapRaw) != "null" {
		_ = json.Unmarshal(groupRoleMapRaw, &cfg.GroupRoleMap)
	}
	if cfg.GroupRoleMap == nil {
		cfg.GroupRoleMap = map[string]string{}
	}
	if enforceMFA != nil {
		cfg.EnforceIDPMFA = *enforceMFA
	}
	return cfg, nil
}

// OIDCConfigByTenant is the same lookup for a tenant already established.
func (db *DB) OIDCConfigByTenant(ctx context.Context, tenantID uuid.UUID) (OIDCConfig, error) {
	var cfg OIDCConfig
	var groupRoleMapRaw json.RawMessage
	var enforceMFA *bool

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select tenant_id, issuer, client_id, client_secret, allowed_domains,
			       provision_users, default_role, group_role_map, enforce_idp_mfa, updated_at
			from tenant_oidc where tenant_id = $1`, tenantID,
		).Scan(&cfg.TenantID, &cfg.Issuer, &cfg.ClientID, &cfg.ClientSecret,
			&cfg.AllowedDomains, &cfg.ProvisionUsers, &cfg.DefaultRole,
			&groupRoleMapRaw, &enforceMFA, &cfg.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCConfig{}, ErrNoOIDCConfig
	}
	if err != nil {
		return OIDCConfig{}, fmt.Errorf("store: read oidc config: %w", err)
	}
	if len(groupRoleMapRaw) > 0 && string(groupRoleMapRaw) != "null" {
		_ = json.Unmarshal(groupRoleMapRaw, &cfg.GroupRoleMap)
	}
	if cfg.GroupRoleMap == nil {
		cfg.GroupRoleMap = map[string]string{}
	}
	if enforceMFA != nil {
		cfg.EnforceIDPMFA = *enforceMFA
	}
	return cfg, nil
}

// UserByEmail finds a user within a known tenant.
//
// Distinct from FindUser, which takes a slug because it runs before a tenant is
// known. Here the tenant already came from the OIDC configuration, so the
// lookup is tenant-scoped and RLS applies.
func (db *DB) UserByEmail(ctx context.Context, tenantID uuid.UUID, email string) (User, error) {
	var u User

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role,
			       may_view_evidence, disabled
			from users where lower(email) = lower($1)`, email,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role,
			&u.MayViewEvidence, &u.Disabled)
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// SoleTenantSlug returns the only tenant's slug, for the private edition.
//
// In a single-tenant deployment there is nothing sensible to ask an operator to
// type at the sign-in page, so the console skips straight to the IdP. Returns
// empty when there is more than one tenant.
func (db *DB) SoleTenantSlug(ctx context.Context) (string, error) {
	var slug string

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select slug from tenants where deleted_at is null
			limit 2`).Scan(&slug)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	var count int
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select count(*) from tenants where deleted_at is null`).Scan(&count)
	})
	if err != nil {
		return "", err
	}
	if count != 1 {
		return "", nil
	}
	return slug, nil
}
