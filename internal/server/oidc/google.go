package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"golang.org/x/oauth2"
)

// The shared "Sign in with Google" (2026-11-29): one Google OAuth client
// for the whole deployment, run by the platform operator, beside the
// identity provider each workspace may bring for itself.
//
// It authenticates an email address and nothing else. Google says who the
// person is; which workspace they reach, and with which role, is decided
// entirely by the accounts that already exist here (api/google_signin.go).
// Nothing Google returns creates an account, a workspace or a role, and the
// only workspaces a sign-in can land in are ones that turned the shared
// button on for themselves.

// GoogleIssuer is Google's OpenID Connect issuer. The only issuer a
// production deployment uses; NewGoogle takes another only through the
// test-only override the server's -google-issuer-for-testing flag sets.
const GoogleIssuer = "https://accounts.google.com"

// GoogleRedirectPath is where Google sends the browser back to. Registered
// in the Google Cloud console as <base-url> + this path, exactly.
const GoogleRedirectPath = "/api/v1/auth/google/callback"

// googleStatePurpose marks a sealed state as the shared Google flow's, so a
// workspace OIDC state (sealed with the same key) can never stand in for it,
// nor it for one: openState requires a tenant, and openGoogleState requires
// this marker.
const googleStatePurpose = "google-signin"

// GoogleConfig is the platform's Google OAuth client.
type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	// Issuer is GoogleIssuer unless a test points the flow at a fake
	// provider. Empty means GoogleIssuer.
	Issuer string
}

// Google runs the shared Google sign-in. A nil *Google is the feature off.
type Google struct {
	svc *Service
	cfg GoogleConfig
}

// NewGoogle builds the shared Google sign-in, or returns nil when the client
// id or secret is missing -- the feature is then off, and every sign-in
// route that needs it answers 404. The sealer seals the in-flight state
// cookie, as the workspace OIDC flow's does; baseURL builds the redirect URI.
func NewGoogle(sealer pki.Sealer, baseURL string, cfg GoogleConfig, now Clock) *Google {
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.Issuer = strings.TrimSuffix(strings.TrimSpace(cfg.Issuer), "/")
	if cfg.ClientID == "" || cfg.ClientSecret == "" || sealer == nil || strings.TrimSpace(baseURL) == "" {
		return nil
	}
	if cfg.Issuer == "" {
		cfg.Issuer = GoogleIssuer
	}
	// The workspace Service is reused for its provider cache, sealer and
	// clock; it never touches the database on this path.
	return &Google{svc: New(nil, sealer, baseURL, now), cfg: cfg}
}

// Issuer is the issuer the flow verifies tokens against: GoogleIssuer in
// production.
func (g *Google) Issuer() string { return g.cfg.Issuer }

// RedirectURI is the exact redirect URI to register with Google.
func (g *Google) RedirectURI() string { return g.svc.baseURL + GoogleRedirectPath }

type googleState struct {
	Purpose    string    `json:"p"`
	State      string    `json:"s"`
	Nonce      string    `json:"n"`
	Verifier   string    `json:"v"`
	RedirectTo string    `json:"r,omitempty"`
	ExpiresAt  time.Time `json:"e"`
}

func (g *Google) oauthConfig(provider *coreoidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     g.cfg.ClientID,
		ClientSecret: g.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  g.RedirectURI(),
		Scopes:       []string{coreoidc.ScopeOpenID, "email", "profile"},
	}
}

// Start begins a shared Google sign-in: state, nonce and a PKCE verifier,
// sealed into the cookie the callback reads, and the authorization URL.
func (g *Google) Start(ctx context.Context, redirectTo string) (StartResult, error) {
	provider, err := g.svc.provider(ctx, g.cfg.Issuer)
	if err != nil {
		return StartResult{}, fmt.Errorf("oidc: discover google: %w", err)
	}
	state, err := randomToken()
	if err != nil {
		return StartResult{}, err
	}
	nonce, err := randomToken()
	if err != nil {
		return StartResult{}, err
	}
	verifier := oauth2.GenerateVerifier()
	sealed, err := g.seal(ctx, googleState{
		Purpose: googleStatePurpose, State: state, Nonce: nonce, Verifier: verifier,
		RedirectTo: safeRedirect(redirectTo), ExpiresAt: g.svc.now().Add(AuthRequestLifetime),
	})
	if err != nil {
		return StartResult{}, err
	}
	return StartResult{
		AuthURL: g.oauthConfig(provider).AuthCodeURL(state,
			coreoidc.Nonce(nonce),
			oauth2.S256ChallengeOption(verifier),
			// Always show Google's account chooser: someone signed in to a
			// personal and a work Google account picks which one.
			oauth2.SetAuthURLParam("prompt", "select_account"),
		),
		SealedState: sealed,
	}, nil
}

func (g *Google) seal(ctx context.Context, v any) (string, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("oidc: encode: %w", err)
	}
	sealed, err := g.svc.sealer.Seal(ctx, body)
	if err != nil {
		return "", fmt.Errorf("oidc: seal: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (g *Google) open(ctx context.Context, encoded string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("%w: malformed cookie", ErrRejected)
	}
	body, err := g.svc.sealer.Open(ctx, raw)
	if err != nil {
		return fmt.Errorf("%w: cookie did not open", ErrRejected)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: cookie is not decodable", ErrRejected)
	}
	return nil
}

// GoogleIdentity is a verified Google sign-in: an address Google vouches
// for, nothing more.
type GoogleIdentity struct {
	Subject    string
	Email      string
	Name       string
	RedirectTo string
}

// Complete verifies the callback: the sealed state first (no round trip to
// Google for a forged callback), then the code exchange with the PKCE
// verifier, then the id_token's signature, issuer, audience (this client)
// and expiry by go-oidc, the nonce here, and email_verified -- which must be
// present and true. Unlike a workspace's own IdP, Google always sends the
// claim, so an absent one is refused rather than given the benefit of the
// doubt.
func (g *Google) Complete(ctx context.Context, sealedState, code, returnedState string) (GoogleIdentity, error) {
	var st googleState
	if err := g.open(ctx, sealedState, &st); err != nil {
		return GoogleIdentity{}, err
	}
	if st.Purpose != googleStatePurpose || st.State == "" || st.Nonce == "" || st.Verifier == "" {
		return GoogleIdentity{}, fmt.Errorf("%w: state is incomplete", ErrRejected)
	}
	if g.svc.now().After(st.ExpiresAt) {
		return GoogleIdentity{}, fmt.Errorf("%w: sign-in expired", ErrRejected)
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(returnedState)) != 1 {
		return GoogleIdentity{}, fmt.Errorf("%w: state mismatch", ErrRejected)
	}
	if code == "" {
		return GoogleIdentity{}, fmt.Errorf("%w: no authorization code", ErrRejected)
	}
	provider, err := g.svc.provider(ctx, g.cfg.Issuer)
	if err != nil {
		return GoogleIdentity{}, fmt.Errorf("oidc: discover google: %w", err)
	}
	token, err := g.oauthConfig(provider).Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return GoogleIdentity{}, fmt.Errorf("%w: code exchange failed: %v", ErrRejected, err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return GoogleIdentity{}, fmt.Errorf("%w: no id_token in the response", ErrRejected)
	}
	idToken, err := provider.Verifier(&coreoidc.Config{ClientID: g.cfg.ClientID, Now: g.svc.now}).Verify(ctx, rawIDToken)
	if err != nil {
		return GoogleIdentity{}, fmt.Errorf("%w: id_token did not verify: %v", ErrRejected, err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		return GoogleIdentity{}, fmt.Errorf("%w: nonce mismatch", ErrRejected)
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return GoogleIdentity{}, fmt.Errorf("%w: could not read claims: %v", ErrRejected, err)
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" || !strings.Contains(email, "@") {
		return GoogleIdentity{}, fmt.Errorf("%w: the id_token carries no email", ErrRejected)
	}
	if claims.EmailVerified == nil || !*claims.EmailVerified {
		return GoogleIdentity{}, fmt.Errorf("%w: Google does not report this address as verified", ErrRejected)
	}
	return GoogleIdentity{
		Subject: idToken.Subject, Email: email,
		Name:       firstNonEmpty(claims.Name, email),
		RedirectTo: st.RedirectTo,
	}, nil
}

// --- The workspace chooser ------------------------------------------------

// GoogleChoiceLifetime bounds how long a verified Google sign-in may wait
// for its person to pick a workspace.
const GoogleChoiceLifetime = 5 * time.Minute

const googleChoicePurpose = "google-choice"

// GoogleChoice is a verified Google sign-in that matched more than one
// workspace, waiting in a sealed cookie for its person to pick one. The
// tenants listed are the only ones the pick may name; each is checked again
// when it is picked.
type GoogleChoice struct {
	Purpose    string    `json:"p"`
	Email      string    `json:"m"`
	Subject    string    `json:"s"`
	TenantIDs  []string  `json:"t"`
	RedirectTo string    `json:"r,omitempty"`
	ExpiresAt  time.Time `json:"e"`
}

// SealChoice seals a pending choice for the browser to hold.
func (g *Google) SealChoice(ctx context.Context, id GoogleIdentity, tenantIDs []string) (string, error) {
	return g.seal(ctx, GoogleChoice{
		Purpose: googleChoicePurpose, Email: id.Email, Subject: id.Subject,
		TenantIDs: tenantIDs, RedirectTo: id.RedirectTo,
		ExpiresAt: g.svc.now().Add(GoogleChoiceLifetime),
	})
}

// ErrChoiceExpired is a pending choice past its lifetime.
var ErrChoiceExpired = errors.New("oidc: workspace choice expired")

// OpenChoice opens a pending choice, refusing one that is malformed, not a
// choice, or expired.
func (g *Google) OpenChoice(ctx context.Context, encoded string) (GoogleChoice, error) {
	var c GoogleChoice
	if err := g.open(ctx, encoded, &c); err != nil {
		return GoogleChoice{}, err
	}
	if c.Purpose != googleChoicePurpose || c.Email == "" || len(c.TenantIDs) == 0 {
		return GoogleChoice{}, fmt.Errorf("%w: choice is incomplete", ErrRejected)
	}
	if g.svc.now().After(c.ExpiresAt) {
		return GoogleChoice{}, ErrChoiceExpired
	}
	return c, nil
}
