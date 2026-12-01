// Package oidc runs the console's OpenID Connect sign-in.
//
// The tenant is decided by which configuration the flow was *started* against,
// and is carried through the round trip inside a sealed cookie. Nothing the
// identity provider returns can change it. That is the same principle as
// per-tenant issuing CAs (docs/adr/0006): the boundary is structural, not a
// claim the application has to parse correctly every time.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
)

// AuthRequestLifetime bounds how long a sign-in may take.
//
// Ten minutes is generous for a redirect and a password prompt, and short
// enough that a sealed state cookie left in a browser history is not a standing
// invitation.
const AuthRequestLifetime = 10 * time.Minute

// providerCacheTTL is how long a discovery document is reused. Rotating an
// IdP's signing keys is picked up by go-oidc's own JWKS refresh; this only
// caches endpoint URLs.
const providerCacheTTL = time.Hour

var (
	ErrNotConfigured = errors.New("oidc: tenant has no identity provider")
	// ErrRejected covers every failure a caller may see. The specifics go to
	// the log: this endpoint is reachable by anyone.
	ErrRejected = errors.New("oidc: sign-in rejected")
)

type Clock func() time.Time

type Service struct {
	db     *store.DB
	sealer pki.Sealer
	now    Clock

	// baseURL is this deployment's own origin, used to build the redirect URI.
	// It must match what is registered at the IdP exactly.
	baseURL string

	mu        sync.Mutex
	providers map[string]cachedProvider
}

type cachedProvider struct {
	provider *coreoidc.Provider
	fetched  time.Time
}

func New(db *store.DB, sealer pki.Sealer, baseURL string, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{
		db:        db,
		sealer:    sealer,
		now:       now,
		baseURL:   strings.TrimSuffix(baseURL, "/"),
		providers: map[string]cachedProvider{},
	}
}

// RedirectPath is where the IdP sends the browser back to.
const RedirectPath = "/api/v1/auth/oidc/callback"

func (s *Service) redirectURI() string { return s.baseURL + RedirectPath }

// --- Start ----------------------------------------------------------------

// StartResult is what the caller needs to send the browser onwards.
type StartResult struct {
	// AuthURL is the identity provider's authorization endpoint.
	AuthURL string
	// SealedState goes into a short-lived cookie and comes back on the
	// callback. It carries the tenant, the nonce, and the PKCE verifier.
	SealedState string
}

// Start begins a sign-in for a tenant.
func (s *Service) Start(ctx context.Context, tenantSlug, redirectTo string) (StartResult, error) {
	cfg, err := s.db.OIDCConfigBySlug(ctx, tenantSlug)
	if err != nil {
		if errors.Is(err, store.ErrNoOIDCConfig) {
			return StartResult{}, ErrNotConfigured
		}
		return StartResult{}, err
	}

	provider, err := s.provider(ctx, cfg.Issuer)
	if err != nil {
		return StartResult{}, fmt.Errorf("oidc: discover %s: %w", cfg.Issuer, err)
	}

	secret, err := s.sealer.Open(ctx, cfg.ClientSecret)
	if err != nil {
		return StartResult{}, fmt.Errorf("oidc: open client secret: %w", err)
	}

	state, err := randomToken()
	if err != nil {
		return StartResult{}, err
	}
	nonce, err := randomToken()
	if err != nil {
		return StartResult{}, err
	}
	// PKCE. Not strictly required for a confidential client, but it costs
	// nothing and closes code interception if the redirect ever leaks -- via a
	// browser extension, a misconfigured proxy, or a logged Referer.
	verifier := oauth2.GenerateVerifier()

	sealed, err := s.sealState(ctx, authState{
		TenantID:   cfg.TenantID,
		State:      state,
		Nonce:      nonce,
		Verifier:   verifier,
		RedirectTo: safeRedirect(redirectTo),
		ExpiresAt:  s.now().Add(AuthRequestLifetime),
	})
	if err != nil {
		return StartResult{}, err
	}

	conf := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: string(secret),
		Endpoint:     provider.Endpoint(),
		RedirectURL:  s.redirectURI(),
		Scopes:       []string{coreoidc.ScopeOpenID, "profile", "email"},
	}

	return StartResult{
		AuthURL: conf.AuthCodeURL(state,
			coreoidc.Nonce(nonce),
			oauth2.S256ChallengeOption(verifier),
		),
		SealedState: sealed,
	}, nil
}

// --- Callback -------------------------------------------------------------

// Identity is a verified sign-in.
type Identity struct {
	TenantID uuid.UUID
	Subject  string
	Email    string
	Name     string
	Groups   []string
	Role     string
	// RedirectTo is where the console should land, already validated.
	RedirectTo string
	// MFA is whether the identity provider says the person used a second
	// factor, from the id_token's amr (RFC 8176) or acr claim. The
	// workspace decides whether to take its word (accept_idp_mfa).
	MFA bool
}

// Complete verifies the callback and returns the authenticated identity.
//
// The order matters. The state cookie is opened and checked before the
// authorization code is exchanged, so a forged callback costs no round trip to
// the IdP. The ID token is then verified for signature, issuer, audience, and
// expiry by go-oidc, and the nonce is checked here against the one this
// deployment generated -- which is what stops a token minted for another
// session being replayed into this one.
func (s *Service) Complete(ctx context.Context, sealedState, code, returnedState string) (Identity, error) {
	state, err := s.openState(ctx, sealedState)
	if err != nil {
		return Identity{}, err
	}
	if s.now().After(state.ExpiresAt) {
		return Identity{}, fmt.Errorf("%w: sign-in expired", ErrRejected)
	}
	// Constant time: the state is a secret and comparing it with == leaks its
	// prefix to a patient attacker.
	if subtle.ConstantTimeCompare([]byte(state.State), []byte(returnedState)) != 1 {
		return Identity{}, fmt.Errorf("%w: state mismatch", ErrRejected)
	}
	if code == "" {
		return Identity{}, fmt.Errorf("%w: no authorization code", ErrRejected)
	}

	cfg, err := s.db.OIDCConfigByTenant(ctx, state.TenantID)
	if err != nil {
		return Identity{}, ErrNotConfigured
	}
	provider, err := s.provider(ctx, cfg.Issuer)
	if err != nil {
		return Identity{}, fmt.Errorf("oidc: discover %s: %w", cfg.Issuer, err)
	}
	secret, err := s.sealer.Open(ctx, cfg.ClientSecret)
	if err != nil {
		return Identity{}, fmt.Errorf("oidc: open client secret: %w", err)
	}

	conf := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: string(secret),
		Endpoint:     provider.Endpoint(),
		RedirectURL:  s.redirectURI(),
		Scopes:       []string{coreoidc.ScopeOpenID, "profile", "email"},
	}

	token, err := conf.Exchange(ctx, code, oauth2.VerifierOption(state.Verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("%w: code exchange failed: %v", ErrRejected, err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		// An OAuth2 access token is not proof of identity. Without an ID token
		// there is nothing here we are willing to authenticate.
		return Identity{}, fmt.Errorf("%w: no id_token in the response", ErrRejected)
	}

	idToken, err := provider.Verifier(&coreoidc.Config{ClientID: cfg.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: id_token did not verify: %v", ErrRejected, err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(state.Nonce)) != 1 {
		return Identity{}, fmt.Errorf("%w: nonce mismatch", ErrRejected)
	}

	var claims struct {
		Email         string   `json:"email"`
		EmailVerified *bool    `json:"email_verified"`
		Name          string   `json:"name"`
		PreferredName string   `json:"preferred_username"`
		Groups        []string `json:"groups"`
		AMR           []string `json:"amr"`
		ACR           string   `json:"acr"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("%w: could not read claims: %v", ErrRejected, err)
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		return Identity{}, fmt.Errorf("%w: the id_token carries no email", ErrRejected)
	}
	// Checked only when the IdP says so. Several major providers omit the claim
	// entirely, and treating "absent" as "unverified" would lock out their
	// customers; treating "false" as fine would accept an address the IdP
	// itself does not vouch for.
	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return Identity{}, fmt.Errorf("%w: the identity provider reports this address as unverified", ErrRejected)
	}
	if !cfg.DomainAllowed(email) {
		return Identity{}, fmt.Errorf("%w: %s is not in an allowed domain", ErrRejected, email)
	}

	// Determine the role from group mapping if configured.
	role := ""
	if len(cfg.GroupRoleMap) > 0 && len(claims.Groups) > 0 {
		for _, group := range claims.Groups {
			if mappedRole, ok := cfg.GroupRoleMap[group]; ok {
				role = mappedRole
				break
			}
		}
	}

	// Enforce IdP MFA if the tenant requires it.
	if cfg.EnforceIDPMFA && !AssertedMFA(claims.AMR, claims.ACR) {
		return Identity{}, fmt.Errorf("%w: multi-factor authentication is required by this workspace", ErrRejected)
	}

	return Identity{
		TenantID:   state.TenantID,
		Subject:    idToken.Subject,
		Email:      email,
		Name:       firstNonEmpty(claims.Name, claims.PreferredName, email),
		Groups:     claims.Groups,
		Role:       role,
		RedirectTo: state.RedirectTo,
		MFA:        AssertedMFA(claims.AMR, claims.ACR),
	}, nil
}

// ResolveUser maps a verified identity to a console user.
//
// Provisioning is off unless the tenant turned it on. An IdP frequently
// authenticates a wider population than the customer means to give a security
// console to -- contractors, service accounts, the whole directory -- so the
// default is that somebody must already exist here.
func (s *Service) ResolveUser(ctx context.Context, identity Identity) (store.User, error) {
	u, _, err := s.ResolveUserGated(ctx, identity, nil)
	return u, err
}

// RoleGate decides the role an account created on first sign-in is actually
// given, from the role the configuration asks for. The API's gate gives a
// person Analyst instead of Owner or Admin while a second person has not
// approved it (M1).
type RoleGate func(ctx context.Context, tenantID uuid.UUID, wanted string) (string, error)

// Provisioned says whether ResolveUserGated created the account, and the
// role the configuration asked for -- which is above the account's role
// when the gate held part of it back.
type Provisioned struct {
	Created bool
	Wanted  string
}

// ResolveUserGated is ResolveUser with a gate on the role a newly created
// account gets. A nil gate gives the configured default role, as before. An
// existing account's role is never changed here, unless the tenant's group
// mapping overrides it.
func (s *Service) ResolveUserGated(ctx context.Context, identity Identity, gate RoleGate) (store.User, Provisioned, error) {
	user, err := s.db.UserByEmail(ctx, identity.TenantID, identity.Email)
	if err == nil {
		if user.Disabled {
			return store.User{}, Provisioned{}, fmt.Errorf("%w: account is disabled", ErrRejected)
		}
		if identity.Role != "" {
			user.Role = identity.Role
		}
		return user, Provisioned{}, nil
	}

	cfg, cfgErr := s.db.OIDCConfigByTenant(ctx, identity.TenantID)
	if cfgErr != nil || !cfg.ProvisionUsers {
		return store.User{}, Provisioned{}, fmt.Errorf("%w: no account for %s", ErrRejected, identity.Email)
	}

	role := cfg.DefaultRole
	if identity.Role != "" {
		role = identity.Role
	}
	if gate != nil {
		if role, err = gate(ctx, identity.TenantID, role); err != nil {
			return store.User{}, Provisioned{}, fmt.Errorf("oidc: provision user: %w", err)
		}
	}
	created, err := s.db.CreateUser(ctx, store.User{
		TenantID:    identity.TenantID,
		Email:       identity.Email,
		DisplayName: identity.Name,
		Role:        role,
	})
	if err != nil {
		return store.User{}, Provisioned{}, fmt.Errorf("oidc: provision user: %w", err)
	}
	return created, Provisioned{Created: true, Wanted: cfg.DefaultRole}, nil
}

// --- Provider cache -------------------------------------------------------

func (s *Service) provider(ctx context.Context, issuer string) (*coreoidc.Provider, error) {
	s.mu.Lock()
	cached, ok := s.providers[issuer]
	s.mu.Unlock()

	if ok && s.now().Sub(cached.fetched) < providerCacheTTL {
		return cached.provider, nil
	}

	provider, err := coreoidc.NewProvider(ctx, issuer)
	if err != nil {
		// Serve a stale provider rather than failing sign-in over a discovery
		// blip: the endpoints rarely move, and go-oidc refreshes signing keys
		// independently.
		if ok {
			return cached.provider, nil
		}
		return nil, err
	}

	s.mu.Lock()
	s.providers[issuer] = cachedProvider{provider: provider, fetched: s.now()}
	s.mu.Unlock()

	return provider, nil
}

// --- Sealed state ---------------------------------------------------------

type authState struct {
	TenantID   uuid.UUID `json:"t"`
	State      string    `json:"s"`
	Nonce      string    `json:"n"`
	Verifier   string    `json:"v"`
	RedirectTo string    `json:"r,omitempty"`
	ExpiresAt  time.Time `json:"e"`
}

// sealState encrypts the in-flight sign-in for the browser to hold.
//
// A cookie rather than a database row: the sign-in endpoint is
// unauthenticated, and a row per attempt is a write amplifier anyone on the
// internet can pull. Sealed with AES-GCM, so the client can read nothing and
// change nothing.
func (s *Service) sealState(ctx context.Context, state authState) (string, error) {
	body, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("oidc: encode state: %w", err)
	}
	sealed, err := s.sealer.Seal(ctx, body)
	if err != nil {
		return "", fmt.Errorf("oidc: seal state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *Service) openState(ctx context.Context, encoded string) (authState, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return authState{}, fmt.Errorf("%w: malformed state", ErrRejected)
	}
	body, err := s.sealer.Open(ctx, raw)
	if err != nil {
		return authState{}, fmt.Errorf("%w: state did not open", ErrRejected)
	}

	var state authState
	if err := json.Unmarshal(body, &state); err != nil {
		return authState{}, fmt.Errorf("%w: state is not decodable", ErrRejected)
	}
	if state.TenantID == uuid.Nil || state.State == "" || state.Nonce == "" {
		return authState{}, fmt.Errorf("%w: state is incomplete", ErrRejected)
	}
	return state, nil
}

// --- Helpers --------------------------------------------------------------

// AssertedMFA reports whether an id_token says a second factor was used:
// an amr value (RFC 8176) naming one -- "mfa", a one-time code, a hardware
// or software key, a smart card -- or an acr naming multi-factor or an
// assurance level that implies it. Absent both, nothing is assumed.
func AssertedMFA(amr []string, acr string) bool {
	for _, v := range amr {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "mfa", "otp", "hwk", "swk", "sc", "fido", "u2f", "webauthn":
			return true
		}
	}
	acr = strings.ToLower(acr)
	for _, marker := range []string{"mfa", "multi-factor", "multifactor", "multipleauthn", "aal2", "aal3"} {
		if strings.Contains(acr, marker) {
			return true
		}
	}
	return false
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("oidc: generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// safeRedirect keeps the post-sign-in landing spot inside this origin.
//
// The value reaches us as a query parameter, so without this the sign-in
// endpoint is an open redirect wearing the console's domain -- exactly the
// thing a phishing page wants to borrow.
func safeRedirect(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return "/"
	}
	// Must be a rooted path, and must not be protocol-relative ("//evil.example"
	// is a valid absolute URL to a browser) or contain a scheme.
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return "/"
	}
	if strings.Contains(target, "\\") {
		return "/"
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" {
		return "/"
	}
	return parsed.RequestURI()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// SealSecret is a helper for provisioning: it seals a client secret for
// storage with the same key the rest of the platform uses.
func SealSecret(ctx context.Context, sealer pki.Sealer, secret string) ([]byte, error) {
	return sealer.Seal(ctx, []byte(secret))
}

// CheckIssuer reports whether an issuer's discovery document can be fetched,
// through the same hourly cache sign-in uses -- so the status page's probe
// costs the identity provider nothing sign-in would not have cost anyway,
// and a document that was reachable within the hour counts as reachable.
func (s *Service) CheckIssuer(ctx context.Context, issuer string) error {
	_, err := s.provider(ctx, issuer)
	return err
}

// fingerprintIssuer is used in logs so a misconfigured issuer is identifiable
// without printing a full URL that may carry a tenant identifier.
func fingerprintIssuer(issuer string) string {
	sum := sha256.Sum256([]byte(issuer))
	return base64.RawURLEncoding.EncodeToString(sum[:6])
}
