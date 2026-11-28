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

// SAML 2.0 sign-in, beside OIDC (0109). The configuration is per workspace
// and follows the OIDC rules for who may come in: allowed domains, whether
// an unknown person is created on first sign-in, and the role they get.

var (
	// ErrNoSAMLConfig is "this workspace has no SAML identity provider".
	ErrNoSAMLConfig = errors.New("store: tenant has no SAML identity provider configured")
	// ErrAssertionReplayed is an assertion id already accepted once.
	ErrAssertionReplayed = errors.New("store: SAML assertion already used")
)

// SAMLConfig is a workspace's SAML identity provider and the SP key pair it
// talks to it with. SPKey is sealed.
type SAMLConfig struct {
	TenantID        uuid.UUID
	Slug            string
	Enabled         bool
	IdPMetadata     string
	MetadataURL     string
	IdPEntityID     string
	SPKey           []byte
	SPCert          []byte
	EmailAttribute  string
	GroupsAttribute string
	GroupRoles      map[string]string
	AllowedDomains  []string
	ProvisionUsers  bool
	DefaultRole     string
	UpdatedAt       time.Time
}

// DomainAllowed is OIDCConfig.DomainAllowed, the same rule for SAML.
func (c SAMLConfig) DomainAllowed(email string) bool {
	return OIDCConfig{AllowedDomains: c.AllowedDomains}.DomainAllowed(email)
}

// PutSAMLConfig stores or replaces a workspace's SAML configuration.
func (db *DB) PutSAMLConfig(ctx context.Context, cfg SAMLConfig) error {
	err := db.InTenant(ctx, cfg.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return putSAMLConfigTx(ctx, tx, cfg)
	})
	if err != nil {
		return fmt.Errorf("store: put saml config: %w", err)
	}
	return nil
}

// PutSAMLConfigWithRecoveryCode is PutOIDCConfigWithRecoveryCode for SAML:
// the configuration, the owner's new recovery code and the fallback close
// commit together or not at all.
func (db *DB) PutSAMLConfigWithRecoveryCode(ctx context.Context, cfg SAMLConfig, createdBy uuid.UUID, codeHash []byte) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := putSAMLConfigTx(ctx, tx, cfg); err != nil {
			return err
		}
		if err := setSignInRecoveryCodeTx(ctx, tx, cfg.TenantID, createdBy, codeHash); err != nil {
			return err
		}
		return closeOTPFallbackTx(ctx, tx, cfg.TenantID)
	})
	if err != nil {
		return fmt.Errorf("store: put saml config: %w", err)
	}
	return nil
}

func putSAMLConfigTx(ctx context.Context, tx pgx.Tx, cfg SAMLConfig) error {
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "analyst"
	}
	if cfg.AllowedDomains == nil {
		cfg.AllowedDomains = []string{}
	}
	if cfg.GroupRoles == nil {
		cfg.GroupRoles = map[string]string{}
	}
	roles, err := json.Marshal(cfg.GroupRoles)
	if err != nil {
		return fmt.Errorf("store: encode group roles: %w", err)
	}
	_, err = tx.Exec(ctx, `
		insert into tenant_saml (tenant_id, enabled, idp_metadata, metadata_url, idp_entity_id,
		                         sp_key, sp_cert, email_attribute, groups_attribute, group_roles,
		                         allowed_domains, provision_users, default_role)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		on conflict (tenant_id) do update
		set enabled = excluded.enabled,
		    idp_metadata = excluded.idp_metadata,
		    metadata_url = excluded.metadata_url,
		    idp_entity_id = excluded.idp_entity_id,
		    sp_key = excluded.sp_key,
		    sp_cert = excluded.sp_cert,
		    email_attribute = excluded.email_attribute,
		    groups_attribute = excluded.groups_attribute,
		    group_roles = excluded.group_roles,
		    allowed_domains = excluded.allowed_domains,
		    provision_users = excluded.provision_users,
		    default_role = excluded.default_role,
		    updated_at = now()`,
		cfg.TenantID, cfg.Enabled, cfg.IdPMetadata, cfg.MetadataURL, cfg.IdPEntityID,
		cfg.SPKey, cfg.SPCert, cfg.EmailAttribute, cfg.GroupsAttribute, roles,
		cfg.AllowedDomains, cfg.ProvisionUsers, cfg.DefaultRole)
	return err
}

const samlColumns = `s.tenant_id, t.slug, s.enabled, s.idp_metadata, s.metadata_url, s.idp_entity_id,
	s.sp_key, s.sp_cert, s.email_attribute, s.groups_attribute, s.group_roles,
	s.allowed_domains, s.provision_users, s.default_role, s.updated_at`

func scanSAML(row pgx.Row) (SAMLConfig, error) {
	var c SAMLConfig
	var roles []byte
	err := row.Scan(&c.TenantID, &c.Slug, &c.Enabled, &c.IdPMetadata, &c.MetadataURL, &c.IdPEntityID,
		&c.SPKey, &c.SPCert, &c.EmailAttribute, &c.GroupsAttribute, &roles,
		&c.AllowedDomains, &c.ProvisionUsers, &c.DefaultRole, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SAMLConfig{}, ErrNoSAMLConfig
	}
	if err != nil {
		return SAMLConfig{}, fmt.Errorf("store: read saml config: %w", err)
	}
	if err := json.Unmarshal(roles, &c.GroupRoles); err != nil {
		return SAMLConfig{}, fmt.Errorf("store: decode group roles: %w", err)
	}
	return c, nil
}

// SAMLConfigByTenant reads a workspace's SAML configuration.
func (db *DB) SAMLConfigByTenant(ctx context.Context, tenantID uuid.UUID) (SAMLConfig, error) {
	var cfg SAMLConfig
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		cfg, err = scanSAML(tx.QueryRow(ctx, `
			select `+samlColumns+`
			from tenant_saml s join tenants t on t.id = s.tenant_id
			where s.tenant_id = $1`, tenantID))
		return err
	})
	return cfg, err
}

// SAMLConfigBySlug is the sign-in endpoints' lookup, before anyone is
// authenticated: System-scoped for the reason OIDCConfigBySlug gives. The
// slug selects a configuration and nothing more.
func (db *DB) SAMLConfigBySlug(ctx context.Context, slug string) (SAMLConfig, error) {
	var cfg SAMLConfig
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		cfg, err = scanSAML(tx.QueryRow(ctx, `
			select `+samlColumns+`
			from tenant_saml s join tenants t on t.id = s.tenant_id
			where t.slug = $1 and t.deleted_at is null`, strings.TrimSpace(slug)))
		return err
	})
	return cfg, err
}

// DeleteSAMLConfig removes a workspace's SAML configuration.
func (db *DB) DeleteSAMLConfig(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var removed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from tenant_saml where tenant_id = $1`, tenantID)
		removed = tag.RowsAffected() > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: delete saml config: %w", err)
	}
	return removed, nil
}

// ConsumeSAMLAssertion records an accepted assertion id until it expires,
// and refuses one already recorded: the replay check, shared by every
// replica through the database rather than one process's memory.
func (db *DB) ConsumeSAMLAssertion(ctx context.Context, tenantID uuid.UUID, assertionID string, expiresAt time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into saml_assertions (tenant_id, assertion_id, expires_at)
			values ($1, $2, $3)
			on conflict (tenant_id, assertion_id) do nothing`, tenantID, assertionID, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAssertionReplayed
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrAssertionReplayed) {
		return fmt.Errorf("store: consume saml assertion: %w", err)
	}
	return err
}
