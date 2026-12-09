package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// maxServiceAccountTokenLifetime caps how long a service-account token can be
// valid for.
//
// The same reasoning maxTokenLifetime gives for enrollment tokens, at a
// longer ceiling: an API credential handed to a real integration is meant to
// outlive a single rollout, but "never expires" is still the wrong default --
// an operator who asked for that will ask again in a year when it leaks, and
// a hard ceiling bounds the worst case without anyone having to remember.
// 400 days rather than 365: long enough that an annual rotation does not
// leave a one-day gap where the old token has expired and nobody has minted
// the new one yet, the same reasoning GitHub's own personal-access-token
// default ceiling gives.
const maxServiceAccountTokenLifetime = 400 * 24 * time.Hour

type createServiceAccountRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

// serviceAccountSummary never carries token material -- there is nothing to
// carry, since no query returns a token's plaintext once it has been shown.
type serviceAccountSummary struct {
	ID          uuid.UUID `json:"id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	Disabled    bool      `json:"disabled"`
}

func toServiceAccountSummary(u store.User) serviceAccountSummary {
	return serviceAccountSummary{
		ID: u.ID, Email: u.Email, DisplayName: u.DisplayName,
		Role: u.Role, Disabled: u.Disabled,
	}
}

// handleCreateServiceAccount mints a machine identity. Minting its first
// token is a separate call: a service account with no live token yet is a
// legitimate, inspectable state (an integration being provisioned ahead of
// time), where enrollment tokens have no equivalent because a token is all
// an enrollment token is.
func (s *Server) handleCreateServiceAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	var req createServiceAccountRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "email is required")
		return
	}
	if req.Role == "" {
		req.Role = "analyst"
	}
	if !validRole(req.Role) {
		writeError(w, r, http.StatusBadRequest, "unknown role")
		return
	}
	// An owner-role service account is an owner's credentials on a machine:
	// it holds every right the owner has and no second factor at all. Only
	// the owner -- signing in as a person, not over a token -- may mint one,
	// the same rule the invitations and role-change handlers keep. An admin
	// who could mint it would hold the owner's power with no step-up and no
	// audit identity of its own; the invitation path is where a second owner
	// is added.
	if req.Role == "owner" && p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "service_account.create", p.TenantID.String(),
			map[string]any{"role": req.Role, "email": req.Email})
		writeError(w, r, http.StatusForbidden, "only the workspace owner can create an owner-role service account")
		return
	}

	// M1: an Owner- or Admin-level machine identity is an Owner or Admin
	// grant like any other, and waits for a second person when the
	// workspace asks for one.
	if adminRole(req.Role) {
		body, _ := json.Marshal(req)
		if s.p8GateReplayParams(w, r, p, store.ChangeActionRoleGrantAdmin, replayParams{
			Route: "service_account.create", Role: req.Role,
			Summary: fmt.Sprintf("create the %s service account %s", roleTitleBare(req.Role), req.Email),
		}, body) {
			return
		}
	}

	sa, err := s.db.CreateServiceAccount(r.Context(), p.TenantID, req.Email, req.DisplayName, req.Role)
	if errors.Is(err, store.ErrUserExists) {
		writeError(w, r, http.StatusConflict, "an account with that identifier already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "service_account.create", "user", sa.ID.String(), map[string]any{
		"email": sa.Email, "role": sa.Role,
	})
	writeJSON(w, r, http.StatusCreated, toServiceAccountSummary(sa))
}

// handleListServiceAccounts is readable by any authenticated tenant member,
// the same as handleListUsers and handleListEnrollmentTokens: it names
// identities and roles, not secrets.
func (s *Server) handleListServiceAccounts(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	accounts, err := s.db.ListServiceAccounts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]serviceAccountSummary, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, toServiceAccountSummary(a))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"service_accounts": out})
}

// handleDisableServiceAccount turns the identity off, which stops every token
// it has ever been issued in one call -- see DisableServiceAccount's own
// comment for why that matters more than revoking each token individually.
func (s *Server) handleDisableServiceAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed service account id")
		return
	}

	if err := s.db.DisableServiceAccount(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "service_account.disable", "user", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"disabled": true})
}

type createServiceAccountTokenRequest struct {
	Label         string `json:"label"`
	ExpiresInDays int    `json:"expires_in_days"`
	// Scopes narrows the token to the surfaces named, the same vocabulary
	// API keys use, plus scopeProtectionDisable for an owner-role account.
	// Empty is an unscoped token: everything the account's role allows --
	// except the acts only protection:disable reaches.
	Scopes []string `json:"scopes"`
}

type createServiceAccountTokenResponse struct {
	ID uuid.UUID `json:"id"`
	// Token is returned here and never again, the same rule
	// createTokenResponse follows for enrollment tokens.
	Token     string     `json:"token"`
	Label     string     `json:"label"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// handleCreateServiceAccountToken mints one token for an existing service
// account. Rotation is minting the replacement with this before revoking the
// one it replaces with handleRevokeServiceAccountToken -- neither call
// touches the other's tokens.
func (s *Server) handleCreateServiceAccountToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	saID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed service account id")
		return
	}

	var req createServiceAccountTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	lifetime := time.Duration(req.ExpiresInDays) * 24 * time.Hour
	if lifetime <= 0 {
		lifetime = 90 * 24 * time.Hour
	}
	if lifetime > maxServiceAccountTokenLifetime {
		writeError(w, r, http.StatusBadRequest, "expires_in_days exceeds the 400 day maximum")
		return
	}

	// Confirmed to exist -- and to actually be a service account, not a
	// human user's id -- before a token is minted against it. Without this,
	// a bad id would fail only at the foreign key, indistinguishable here
	// from any other store error.
	sa, err := s.db.GetServiceAccount(r.Context(), p.TenantID, saID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// An owner-role service account's token is the owner's credentials on a
	// machine: every owner right, no second factor. An admin minting it would
	// hold the owner's power unattended -- the same escalation
	// handleCreateServiceAccount keeps owner-only for the account itself.
	if sa.Role == "owner" && p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "service_account.token.create", p.TenantID.String(),
			map[string]any{"service_account": saID.String(), "role": sa.Role})
		writeError(w, r, http.StatusForbidden, "only the workspace owner can mint a token for an owner-role service account")
		return
	}

	scopes := make([]string, 0, len(req.Scopes))
	for _, sc := range req.Scopes {
		if !validServiceAccountTokenScope(sc) {
			writeError(w, r, http.StatusBadRequest, "unknown scope "+sc)
			return
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if msg := siemInboundScopeAlone(scopes); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	// protection:disable is the standing grant that stands in for step-up on
	// the emergency stop, tamper-off and the uninstall code reveal
	// (requireProtectionStepUp). It means something only on an owner-role
	// account, only the owner mints it, and minting it is itself a step-up
	// act: otherwise one unattended credential would turn into another that
	// can take protection off the fleet.
	if slices.Contains(scopes, scopeProtectionDisable) {
		if sa.Role != "owner" {
			writeError(w, r, http.StatusBadRequest, scopeProtectionDisable+" can only be given to a token on an owner-role service account")
			return
		}
		if p.Role != "owner" {
			writeError(w, r, http.StatusForbidden, "only the workspace owner can mint a "+scopeProtectionDisable+" token")
			return
		}
		if !s.requireStepUp(w, r, p, "service_account.token.protection_scope") {
			return
		}
	}

	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		s.fail(w, r, err)
		return
	}

	saved, err := s.db.CreateScopedServiceAccountToken(r.Context(), p.TenantID, saID, hash, req.Label,
		scopes, time.Now().Add(lifetime), &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "service_account.token.create", "user", saID.String(), map[string]any{
		"label":      saved.Label,
		"scopes":     scopes,
		"expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
		"token":      pki.RedactToken(plaintext, pki.ServiceAccountTokenPrefix),
	})
	writeJSON(w, r, http.StatusCreated, createServiceAccountTokenResponse{
		ID: saved.ID, Token: plaintext, Label: saved.Label, Scopes: scopes, ExpiresAt: saved.ExpiresAt,
	})
}

type serviceAccountTokenSummary struct {
	ID         uuid.UUID  `json:"id"`
	Label      string     `json:"label"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Usable     bool       `json:"usable"`
}

// handleListServiceAccountTokens never returns token material, only metadata
// -- the same rule handleListEnrollmentTokens follows, for the same reason:
// no query returns a plaintext token, because none is stored.
func (s *Server) handleListServiceAccountTokens(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	saID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed service account id")
		return
	}

	tokens, err := s.db.ListServiceAccountTokens(r.Context(), tenantID, saID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	now := time.Now()
	out := make([]serviceAccountTokenSummary, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, serviceAccountTokenSummary{
			ID: t.ID, Label: t.Label, ExpiresAt: t.ExpiresAt,
			RevokedAt: t.RevokedAt, LastUsedAt: t.LastUsedAt, Usable: t.Usable(now),
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tokens": out})
}

// handleRevokeServiceAccountToken takes one token out of use immediately,
// without disturbing any other token the same service account holds.
func (s *Server) handleRevokeServiceAccountToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	// The service account id in the path is not consulted beyond routing:
	// RLS already confines tokenID to this tenant, and requiring it to also
	// nest under the named service account would only catch an operator
	// mistyping a URL, not a security boundary -- the same scope
	// handleRevokeEnrollmentToken's tenant-plus-id check already has.
	tokenID, err := uuid.Parse(r.PathValue("token_id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed token id")
		return
	}

	if err := s.db.RevokeServiceAccountToken(r.Context(), p.TenantID, tokenID, time.Now()); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "service_account.token.revoke", "user", r.PathValue("id"), map[string]any{
		"token_id": tokenID.String(),
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}
