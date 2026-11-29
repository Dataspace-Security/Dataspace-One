package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The shared "Sign in with Google" (0250): the per-workspace opt-in, and the
// look-up that maps a Google-verified address to the accounts it may reach.

// AuthMethodGoogle is the auth_method of a session signed in through the
// shared Google button. Distinct from "oidc" (the workspace's own IdP), so
// the sessions list and the audit trail say which one it was.
const AuthMethodGoogle = "google"

// GoogleSignInSetting is a workspace's opt-in to the shared Google button.
type GoogleSignInSetting struct {
	Allowed   bool       `json:"allowed"`
	UpdatedBy *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// GoogleSignInSettingFor reads a workspace's opt-in; off when never saved.
func (db *DB) GoogleSignInSettingFor(ctx context.Context, tenantID uuid.UUID) (GoogleSignInSetting, error) {
	var out GoogleSignInSetting
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var by *uuid.UUID
		var at time.Time
		err := tx.QueryRow(ctx,
			`select allowed, updated_by, updated_at from tenant_google_signin where tenant_id = $1`,
			tenantID).Scan(&out.Allowed, &by, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.UpdatedBy, out.UpdatedAt = by, &at
		return nil
	})
	if err != nil {
		return GoogleSignInSetting{}, fmt.Errorf("store: google sign-in setting: %w", err)
	}
	return out, nil
}

// PutGoogleSignInAllowed saves a workspace's opt-in and returns what it was
// before, for the audit row. The caller checks role and step-up.
func (db *DB) PutGoogleSignInAllowed(ctx context.Context, tenantID, by uuid.UUID, allowed bool) (bool, error) {
	var before bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`select allowed from tenant_google_signin where tenant_id = $1 for update`, tenantID).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into tenant_google_signin (tenant_id, allowed, updated_by, updated_at)
			values ($1, $2, $3, now())
			on conflict (tenant_id) do update
			set allowed = excluded.allowed, updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, allowed, by)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: put google sign-in setting: %w", err)
	}
	return before, nil
}

// GoogleSignInCandidate is one existing account a Google-verified address
// matches, with what decides whether the shared button may sign it in.
type GoogleSignInCandidate struct {
	UserID     uuid.UUID
	TenantID   uuid.UUID
	TenantSlug string
	TenantName string
	Role       string
	// Disabled is a suspended member.
	Disabled bool
	// Allowed is the workspace's opt-in (0250); false when never saved.
	Allowed bool
	// SSORequired is the workspace's sso_required (0109).
	SSORequired bool
	// OwnIssuer and OwnDomains are the workspace's own OIDC provider, when
	// it has one: the shared button is refused under sso_required unless
	// that provider is Google itself.
	OwnIssuer  string
	OwnDomains []string
}

// GoogleSignInCandidates finds every active human account with this email,
// case-insensitively, across workspaces: never a service account, never a
// removed member, never a deleted workspace. Suspended members come back
// marked Disabled so the caller can say why it refused in its log.
//
// System-scoped, like OIDCConfigBySlug: it runs before anyone is signed in,
// and the question -- which workspaces does this address belong to -- is
// cross-tenant by nature. The answer goes only to the person Google just
// proved owns the address, and only for workspaces that opted in.
func (db *DB) GoogleSignInCandidates(ctx context.Context, email string) ([]GoogleSignInCandidate, error) {
	var out []GoogleSignInCandidate
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select u.id, u.tenant_id, t.slug, t.name, u.role, u.disabled,
			       coalesce(g.allowed, false), coalesce(i.sso_required, false),
			       coalesce(o.issuer, ''), coalesce(o.allowed_domains, '{}')
			from users u
			join tenants t on t.id = u.tenant_id and t.deleted_at is null
			left join tenant_google_signin g on g.tenant_id = u.tenant_id
			left join tenant_identity_settings i on i.tenant_id = u.tenant_id
			left join tenant_oidc o on o.tenant_id = u.tenant_id
			where lower(u.email) = lower($1)
			  and not u.is_service_account
			  and u.removed_at is null
			order by t.name, t.slug`, email)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c GoogleSignInCandidate
			if err := rows.Scan(&c.UserID, &c.TenantID, &c.TenantSlug, &c.TenantName, &c.Role,
				&c.Disabled, &c.Allowed, &c.SSORequired, &c.OwnIssuer, &c.OwnDomains); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: google sign-in candidates: %w", err)
	}
	return out, nil
}

// GoogleSignInUser reads the account a candidate named, inside its own
// workspace, with the same filters: active, human, not removed. The role is
// read here, at sign-in, never carried from anything the browser held.
func (db *DB) GoogleSignInUser(ctx context.Context, tenantID, userID uuid.UUID) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role,
			       may_view_evidence, disabled, is_service_account
			from users
			where id = $1 and not is_service_account and removed_at is null`, userID,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role,
			&u.MayViewEvidence, &u.Disabled, &u.IsServiceAccount)
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}
