package oidc_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type harness struct {
	env    *storetest.Env
	svc    *oidc.Service
	idp    *testIdP
	sealer pki.Sealer
	tenant store.Tenant
	now    time.Time
}

func newHarness(t *testing.T, configure func(*store.OIDCConfig)) *harness {
	t.Helper()
	env := storetest.Start(t)
	ctx := t.Context()

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}

	h := &harness{
		env: env, idp: newTestIdP(t), sealer: sealer,
		tenant: env.NewTenant(t, "alpha-bank"),
		now:    time.Now(),
	}
	h.svc = oidc.New(env.DB, sealer, "https://dlp.example.com", func() time.Time { return h.now })

	secret, err := oidc.SealSecret(context.Background(), sealer, "test-client-secret")
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.OIDCConfig{
		TenantID: h.tenant.ID, Issuer: h.idp.issuer(),
		ClientID: "dlp-console", ClientSecret: secret, DefaultRole: "analyst",
	}
	if configure != nil {
		configure(&cfg)
	}
	if err := env.DB.PutOIDCConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	return h
}

// begin runs Start and pulls the state and nonce back out of the URL, the way
// the identity provider would see them.
func (h *harness) begin(t *testing.T, redirectTo string) (sealed string, state string, nonce string) {
	t.Helper()

	result, err := h.svc.Start(t.Context(), h.tenant.Slug, redirectTo)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	parsed, err := url.Parse(result.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()

	// The authorize endpoint records the PKCE challenge, which the token
	// endpoint later checks the verifier against.
	h.idp.lastCodeChallenge = query.Get("code_challenge")

	return result.SealedState, query.Get("state"), query.Get("nonce")
}

// --- Start ----------------------------------------------------------------

func TestStartBuildsAConformantAuthorizationRequest(t *testing.T) {
	h := newHarness(t, nil)

	result, err := h.svc.Start(t.Context(), h.tenant.Slug, "/incidents")
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	parsed, err := url.Parse(result.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()

	if got := query.Get("response_type"); got != "code" {
		t.Errorf("response_type = %q, want code", got)
	}
	if got := query.Get("client_id"); got != "dlp-console" {
		t.Errorf("client_id = %q", got)
	}
	if got := query.Get("redirect_uri"); got != "https://dlp.example.com"+oidc.RedirectPath {
		t.Errorf("redirect_uri = %q", got)
	}
	if !strings.Contains(query.Get("scope"), "openid") {
		t.Errorf("scope = %q, want it to include openid", query.Get("scope"))
	}
	if query.Get("state") == "" || query.Get("nonce") == "" {
		t.Error("state and nonce must both be present")
	}
	if query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" {
		t.Errorf("PKCE missing: challenge=%q method=%q",
			query.Get("code_challenge"), query.Get("code_challenge_method"))
	}
	if result.SealedState == "" {
		t.Error("no sealed state was produced")
	}
	if strings.Contains(result.SealedState, query.Get("nonce")) {
		t.Error("the sealed state exposes the nonce in the clear")
	}
}

func TestStartRefusesAnUnconfiguredTenant(t *testing.T) {
	h := newHarness(t, nil)
	other := h.env.NewTenant(t, "beta-nbfc")

	if _, err := h.svc.Start(t.Context(), other.Slug, ""); !errors.Is(err, oidc.ErrNotConfigured) {
		t.Errorf("err = %v, want ErrNotConfigured", err)
	}
}

// --- The happy path -------------------------------------------------------

func TestCompleteReturnsAVerifiedIdentity(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "/incidents")
	h.idp.setNonce(nonce)

	identity, err := h.svc.Complete(t.Context(), sealed, "auth-code", state)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}

	if identity.TenantID != h.tenant.ID {
		t.Errorf("tenant = %v, want %v", identity.TenantID, h.tenant.ID)
	}
	if identity.Email != "analyst@alpha.example" {
		t.Errorf("email = %q", identity.Email)
	}
	if identity.Subject != "idp-subject-001" {
		t.Errorf("subject = %q", identity.Subject)
	}
	if identity.RedirectTo != "/incidents" {
		t.Errorf("redirect = %q, want /incidents", identity.RedirectTo)
	}
	if h.idp.lastCodeVerifier == "" {
		t.Error("no PKCE verifier reached the token endpoint")
	}
}

// --- What must be refused -------------------------------------------------

func TestStateMismatchIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, _, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	_, err := h.svc.Complete(t.Context(), sealed, "auth-code", "some-other-state")
	if !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected", err)
	}
}

// TestNonceMismatchIsRefused covers a token minted for a different sign-in
// being replayed into this one. The signature and every standard claim check
// out; only the nonce ties it to this browser's request.
func TestNonceMismatchIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, _ := h.begin(t, "")
	h.idp.setNonce("a-nonce-from-somebody-elses-session")

	_, err := h.svc.Complete(t.Context(), sealed, "auth-code", state)
	if !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected", err)
	}
	if err != nil && !strings.Contains(err.Error(), "nonce") {
		t.Errorf("err = %v, want it to name the nonce", err)
	}
}

func TestTokenSignedByAnotherKeyIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.signWithOtherKey = true

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for a token not signed by the published JWKS", err)
	}
}

// TestTokenForAnotherAudienceIsRefused: an ID token issued to a different
// client at the same IdP is a valid token, correctly signed. It is not a token
// for us.
func TestTokenForAnotherAudienceIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.audienceOverride = "some-other-application"

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for a mismatched audience", err)
	}
}

func TestExpiredTokenIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.expiredToken = true

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for an expired token", err)
	}
}

// TestAccessTokenWithoutAnIDTokenIsRefused: an OAuth2 access token says the
// user authorised something, not who they are. Accepting one as identity is the
// classic OAuth-as-authentication mistake.
func TestAccessTokenWithoutAnIDTokenIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.omitIDToken = true

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected when no id_token is returned", err)
	}
}

func TestTamperedStateIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	// Flip a byte in the middle of the sealed blob.
	raw := []byte(sealed)
	raw[len(raw)/2] ^= 0x01
	tampered := string(raw)

	if _, err := h.svc.Complete(t.Context(), tampered, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected", err)
	}
}

func TestExpiredSignInIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	h.now = h.now.Add(oidc.AuthRequestLifetime + time.Minute)

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for an expired sign-in", err)
	}
}

func TestMissingCodeIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, _ := h.begin(t, "")

	if _, err := h.svc.Complete(t.Context(), sealed, "", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected", err)
	}
}

func TestUnverifiedEmailIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	unverified := false
	h.idp.emailVerified = &unverified

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected when the IdP says the address is unverified", err)
	}
}

// TestAbsentEmailVerifiedClaimIsAccepted: several major providers omit the
// claim entirely. Treating absent as unverified would lock out their customers.
func TestAbsentEmailVerifiedClaimIsAccepted(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.emailVerified = nil

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); err != nil {
		t.Errorf("complete: %v", err)
	}
}

// --- Tenant binding -------------------------------------------------------

// TestTenantComesFromTheFlowNotTheToken is the isolation property. The identity
// provider chooses what claims to put in a token; it does not get to choose
// which tenant those claims apply to.
func TestTenantComesFromTheFlowNotTheToken(t *testing.T) {
	h := newHarness(t, nil)
	ctx := t.Context()

	// A second tenant, with its own configuration pointing at the same IdP.
	other := h.env.NewTenant(t, "beta-nbfc")
	secret, err := oidc.SealSecret(context.Background(), h.sealer, "other-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.PutOIDCConfig(ctx, store.OIDCConfig{
		TenantID: other.ID, Issuer: h.idp.issuer(),
		ClientID: "dlp-console", ClientSecret: secret, DefaultRole: "analyst",
	}); err != nil {
		t.Fatal(err)
	}

	// Start the flow against tenant A. Whatever the IdP returns, the identity
	// must belong to A.
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	identity, err := h.svc.Complete(ctx, sealed, "auth-code", state)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if identity.TenantID != h.tenant.ID {
		t.Fatalf("tenant = %v, want %v — the flow's tenant was not honoured",
			identity.TenantID, h.tenant.ID)
	}
	if identity.TenantID == other.ID {
		t.Fatal("a sign-in started for tenant A resolved to tenant B")
	}
}

// --- Domain restriction ---------------------------------------------------

func TestDisallowedDomainIsRefused(t *testing.T) {
	h := newHarness(t, func(cfg *store.OIDCConfig) {
		cfg.AllowedDomains = []string{"alpha.example"}
	})
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	h.idp.email = "contractor@partner.example"

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for a domain outside the allow list", err)
	}
}

func TestAllowedDomainPasses(t *testing.T) {
	h := newHarness(t, func(cfg *store.OIDCConfig) {
		cfg.AllowedDomains = []string{"other.example", "alpha.example"}
	})
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	if _, err := h.svc.Complete(t.Context(), sealed, "auth-code", state); err != nil {
		t.Errorf("complete: %v", err)
	}
}

func TestDomainMatchingIsCaseInsensitive(t *testing.T) {
	cfg := store.OIDCConfig{AllowedDomains: []string{"Alpha.Example"}}
	if !cfg.DomainAllowed("ANALYST@alpha.EXAMPLE") {
		t.Error("domain matching should ignore case")
	}
	if cfg.DomainAllowed("analyst@notalpha.example") {
		t.Error("a suffix match is not a domain match")
	}
	if cfg.DomainAllowed("no-at-sign") {
		t.Error("an address with no domain was allowed")
	}
}

// --- User resolution ------------------------------------------------------

// TestUnknownUserIsRefusedByDefault: an IdP usually authenticates a wider
// population than the customer means to hand a security console to.
func TestUnknownUserIsRefusedByDefault(t *testing.T) {
	h := newHarness(t, nil)
	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)

	identity, err := h.svc.Complete(t.Context(), sealed, "auth-code", state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ResolveUser(t.Context(), identity); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for an account that does not exist", err)
	}
}

func TestExistingUserIsResolved(t *testing.T) {
	h := newHarness(t, nil)
	ctx := t.Context()

	created, err := h.env.DB.CreateUser(ctx, store.User{
		TenantID: h.tenant.ID, Email: "analyst@alpha.example", Role: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}

	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	identity, err := h.svc.Complete(ctx, sealed, "auth-code", state)
	if err != nil {
		t.Fatal(err)
	}

	user, err := h.svc.ResolveUser(ctx, identity)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if user.ID != created.ID {
		t.Errorf("resolved a different user")
	}
	// The role comes from our records, never from the token: an IdP admin must
	// not be able to grant themselves console privileges by editing a claim.
	if user.Role != "admin" {
		t.Errorf("role = %q, want the role we hold", user.Role)
	}
}

func TestProvisioningCreatesTheUserWhenEnabled(t *testing.T) {
	h := newHarness(t, func(cfg *store.OIDCConfig) {
		cfg.ProvisionUsers = true
		cfg.DefaultRole = "auditor"
	})
	ctx := t.Context()

	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	identity, err := h.svc.Complete(ctx, sealed, "auth-code", state)
	if err != nil {
		t.Fatal(err)
	}

	user, err := h.svc.ResolveUser(ctx, identity)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if user.Email != "analyst@alpha.example" {
		t.Errorf("email = %q", user.Email)
	}
	if user.Role != "auditor" {
		t.Errorf("role = %q, want the configured default", user.Role)
	}
	if user.TenantID != h.tenant.ID {
		t.Errorf("provisioned into tenant %v, want %v", user.TenantID, h.tenant.ID)
	}
}

func TestDisabledUserIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	ctx := t.Context()

	user, err := h.env.DB.CreateUser(ctx, store.User{
		TenantID: h.tenant.ID, Email: "analyst@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := disableUser(ctx, h, user.ID); err != nil {
		t.Fatal(err)
	}

	sealed, state, nonce := h.begin(t, "")
	h.idp.setNonce(nonce)
	identity, err := h.svc.Complete(ctx, sealed, "auth-code", state)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := h.svc.ResolveUser(ctx, identity); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("err = %v, want ErrRejected for a disabled account", err)
	}
}

// --- Open redirect --------------------------------------------------------

// TestRedirectTargetsAreConfinedToThisOrigin: the landing spot arrives as a
// query parameter, so without this the sign-in endpoint is an open redirect
// wearing the console's domain — which is exactly what a phishing page wants.
func TestRedirectTargetsAreConfinedToThisOrigin(t *testing.T) {
	h := newHarness(t, nil)

	hostile := []string{
		"https://evil.example/steal",
		"//evil.example/steal",
		"http://evil.example",
		`/\evil.example`,
		"javascript:alert(1)",
	}

	for _, target := range hostile {
		sealed, state, nonce := h.begin(t, target)
		h.idp.setNonce(nonce)

		identity, err := h.svc.Complete(t.Context(), sealed, "auth-code", state)
		if err != nil {
			t.Fatalf("complete for %q: %v", target, err)
		}
		if identity.RedirectTo != "/" {
			t.Errorf("redirect_to %q survived as %q, want /", target, identity.RedirectTo)
		}
	}
}

func TestRelativeRedirectsAreKept(t *testing.T) {
	h := newHarness(t, nil)

	for _, target := range []string{"/incidents", "/devices?status=new", "/"} {
		sealed, state, nonce := h.begin(t, target)
		h.idp.setNonce(nonce)

		identity, err := h.svc.Complete(t.Context(), sealed, "auth-code", state)
		if err != nil {
			t.Fatal(err)
		}
		if identity.RedirectTo != target {
			t.Errorf("redirect_to = %q, want %q", identity.RedirectTo, target)
		}
	}
}

// --- Secret handling ------------------------------------------------------

func TestClientSecretIsSealedAtRest(t *testing.T) {
	h := newHarness(t, nil)

	cfg, err := h.env.DB.OIDCConfigByTenant(t.Context(), h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg.ClientSecret), "test-client-secret") {
		t.Fatal("the client secret is stored in the clear")
	}

	opened, err := h.sealer.Open(context.Background(), cfg.ClientSecret)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(opened) != "test-client-secret" {
		t.Error("the sealed secret did not round-trip")
	}
}

func disableUser(ctx context.Context, h *harness, userID uuid.UUID) error {
	return h.env.DB.InTenant(ctx, h.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update users set disabled = true where id = $1`, userID)
		return err
	})
}
