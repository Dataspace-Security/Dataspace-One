package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LDAP / Active Directory sign-in configuration (0530). The decisions --
// transport, filter, group mapping -- live in internal/server/ldapauth and
// the API; this file is rows.

// AuthMethodLDAP is the auth_method an LDAP sign-in's session records.
const AuthMethodLDAP = "ldap"

// ErrNoLDAPSignIn is "this workspace has no LDAP sign-in configured".
var ErrNoLDAPSignIn = errors.New("store: no LDAP sign-in configured")

// LDAPSignInConfig is one workspace's LDAP sign-in. BindPasswordSealed never
// leaves the server: the API serves HasPassword instead.
type LDAPSignInConfig struct {
	TenantID            uuid.UUID         `json:"-"`
	Enabled             bool              `json:"enabled"`
	URL                 string            `json:"url"`
	StartTLS            bool              `json:"start_tls"`
	CAPEM               string            `json:"ca_pem"`
	BindDN              string            `json:"bind_dn"`
	BindPasswordSealed  []byte            `json:"-"`
	BaseDN              string            `json:"base_dn"`
	LoginAttributes     []string          `json:"login_attributes"`
	GroupRoles          map[string]string `json:"group_roles"`
	DefaultRole         string            `json:"default_role"`
	ProvisionUsers      bool              `json:"provision_users"`
	DepartmentAttribute string            `json:"department_attribute"`
	LastOKAt            *time.Time        `json:"last_ok_at,omitempty"`
	LastError           string            `json:"last_error,omitempty"`
	LastErrorAt         *time.Time        `json:"last_error_at,omitempty"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

const ldapSignInCols = `tenant_id, enabled, url, start_tls, ca_pem, bind_dn, bind_password_sealed,
	base_dn, login_attributes, group_roles::text, default_role, provision_users,
	department_attribute, last_ok_at, last_error, last_error_at, updated_at`

func scanLDAPSignIn(row pgx.Row) (LDAPSignInConfig, error) {
	var (
		c     LDAPSignInConfig
		roles string
	)
	if err := row.Scan(&c.TenantID, &c.Enabled, &c.URL, &c.StartTLS, &c.CAPEM, &c.BindDN,
		&c.BindPasswordSealed, &c.BaseDN, &c.LoginAttributes, &roles, &c.DefaultRole,
		&c.ProvisionUsers, &c.DepartmentAttribute, &c.LastOKAt, &c.LastError, &c.LastErrorAt,
		&c.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LDAPSignInConfig{}, ErrNoLDAPSignIn
		}
		return LDAPSignInConfig{}, err
	}
	c.GroupRoles = map[string]string{}
	_ = json.Unmarshal([]byte(roles), &c.GroupRoles)
	return c, nil
}

// LDAPSignIn reads a workspace's configuration, or ErrNoLDAPSignIn.
func (db *DB) LDAPSignIn(ctx context.Context, tenantID uuid.UUID) (LDAPSignInConfig, error) {
	var c LDAPSignInConfig
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanLDAPSignIn(tx.QueryRow(ctx, `select `+ldapSignInCols+` from tenant_ldap_signin`))
		return err
	})
	return c, err
}

// PutLDAPSignInTx writes the configuration in the caller's transaction, so
// the change and its audit row commit together. A nil BindPasswordSealed
// keeps the stored one (the console never sees it to send it back).
func (db *DB) PutLDAPSignInTx(ctx context.Context, tx pgx.Tx, c LDAPSignInConfig, by uuid.UUID) error {
	roles, err := json.Marshal(c.GroupRoles)
	if err != nil {
		return err
	}
	if c.GroupRoles == nil {
		roles = []byte("{}")
	}
	tag, err := tx.Exec(ctx, `
		insert into tenant_ldap_signin (tenant_id, enabled, url, start_tls, ca_pem, bind_dn,
		    bind_password_sealed, base_dn, login_attributes, group_roles, default_role,
		    provision_users, department_attribute, updated_by, updated_at)
		select $1, $2, $3, $4, $5, $6, coalesce($7, (select bind_password_sealed from tenant_ldap_signin)),
		       $8, $9, $10::jsonb, $11, $12, $13, $14, now()
		where $7::bytea is not null or exists (select 1 from tenant_ldap_signin)
		on conflict (tenant_id) do update set
		    enabled = excluded.enabled, url = excluded.url, start_tls = excluded.start_tls,
		    ca_pem = excluded.ca_pem, bind_dn = excluded.bind_dn,
		    bind_password_sealed = excluded.bind_password_sealed, base_dn = excluded.base_dn,
		    login_attributes = excluded.login_attributes, group_roles = excluded.group_roles,
		    default_role = excluded.default_role, provision_users = excluded.provision_users,
		    department_attribute = excluded.department_attribute,
		    updated_by = excluded.updated_by, updated_at = now()`,
		c.TenantID, c.Enabled, c.URL, c.StartTLS, c.CAPEM, c.BindDN, c.BindPasswordSealed,
		c.BaseDN, c.LoginAttributes, string(roles), c.DefaultRole, c.ProvisionUsers,
		c.DepartmentAttribute, by)
	if err != nil {
		return fmt.Errorf("store: put ldap sign-in: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("store: a bind password is required the first time")
	}
	return nil
}

// DeleteLDAPSignInTx removes the configuration; nobody can sign in with a
// directory password afterwards. pgx.ErrNoRows when there was none.
func (db *DB) DeleteLDAPSignInTx(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `delete from tenant_ldap_signin`)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// NoteLDAPResult records whether the directory answered (a bind as the
// service account and a search that ran), for the integration health page.
// A wrong user password is not a directory failure and is not recorded here.
func (db *DB) NoteLDAPResult(ctx context.Context, tenantID uuid.UUID, at time.Time, failure string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if failure == "" {
			_, err := tx.Exec(ctx, `update tenant_ldap_signin set last_ok_at = $1`, at)
			return err
		}
		_, err := tx.Exec(ctx, `update tenant_ldap_signin set last_error = left($1, 500), last_error_at = $2`, failure, at)
		return err
	})
}
