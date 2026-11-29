package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// googleTestIdP is a real (if minimal) OpenID provider standing in for
// accounts.google.com: discovery, JWKS, and a token endpoint that checks
// PKCE and mints signed id_tokens, with knobs for a hostile provider.
type googleTestIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu            sync.Mutex
	email         string
	emailVerified *bool
	nonce         string
	challenge     string
	audience      string // overrides the client id when set
	nonceOverride string
}

func newGoogleTestIdP(t *testing.T) *googleTestIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &googleTestIdP{key: key}
	verified := true
	idp.emailVerified = &verified
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u := idp.server.URL
		write(w, map[string]any{
			"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token",
			"jwks_uri": u + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		write(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: idp.key.Public(), KeyID: "g1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idp.mu.Lock()
		defer idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge {
			http.Error(w, "PKCE verifier does not match", http.StatusBadRequest)
			return
		}
		clientID, _, ok := r.BasicAuth()
		if !ok {
			clientID = r.Form.Get("client_id")
		}
		aud := clientID
		if idp.audience != "" {
			aud = idp.audience
		}
		nonce := idp.nonce
		if idp.nonceOverride != "" {
			nonce = idp.nonceOverride
		}
		now := time.Now()
		claims := map[string]any{
			"iss": idp.server.URL, "sub": "google-sub-" + idp.email, "aud": aud,
			"exp": now.Add(time.Hour).Unix(), "iat": now.Add(-time.Minute).Unix(),
			"nonce": nonce, "email": idp.email, "name": "Google Person",
		}
		if idp.emailVerified != nil {
			claims["email_verified"] = *idp.emailVerified
		}
		body, _ := json.Marshal(claims)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: idp.key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "g1"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		obj, err := signer.Sign(body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		tok, _ := obj.CompactSerialize()
		write(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": tok})
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

const googleTestClientID = "shared-google-client"

// newGoogleFixture is the standard fixture with the shared Google sign-in
// configured against idp.
func newGoogleFixture(t *testing.T, idp *googleTestIdP) *fixture {
	t.Helper()
	return newFixtureWithEnvOptions(t, func(_ *storetest.Env, o *api.Options) {
		o.GoogleSignIn = oidc.NewGoogle(o.Sealer, "https://console.example", oidc.GoogleConfig{
			ClientID: googleTestClientID, ClientSecret: "test-only-secret", Issuer: idp.server.URL,
		}, time.Now)
	})
}

func (f *fixture) allowGoogle(t *testing.T, tenantID uuid.UUID, allowed bool) {
	t.Helper()
	if _, err := f.env.DB.PutGoogleSignInAllowed(t.Context(), tenantID, uuid.Nil, allowed); err != nil {
		t.Fatal(err)
	}
}

// googleMember adds a member with an address unique to this test. The
// Google match is deliberately cross-workspace, and the test database is
// shared by every test in the package, so the fixture's fixed addresses
// (analyst@alpha.example, ...) exist in many other tests' workspaces too.
func (f *fixture) googleMember(t *testing.T, tenantID uuid.UUID, role string) store.User {
	t.Helper()
	u, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: tenantID, Email: "g-" + uuid.NewString()[:8] + "@alpha.example", Role: role,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// googleSignIn runs start, then the callback as email, from one source
// address, the way a browser would.
func (f *fixture) googleSignIn(t *testing.T, idp *googleTestIdP, email string) *httptest.ResponseRecorder {
	t.Helper()
	source := "test-" + uuid.NewString()
	start := f.oidcGetFrom(t, "/api/v1/auth/google/start?redirect_to=/incidents", source)
	if start.Code != http.StatusFound {
		t.Fatalf("start = %d %s", start.Code, start.Body)
	}
	loc, err := url.Parse(start.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), idp.server.URL+"/authorize") {
		t.Fatalf("start went to %q", start.Header().Get("Location"))
	}
	q := loc.Query()
	if q.Get("client_id") != googleTestClientID || q.Get("redirect_uri") != "https://console.example/api/v1/auth/google/callback" ||
		q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatalf("authorization request = %v", q)
	}
	idp.mu.Lock()
	idp.email, idp.nonce, idp.challenge = email, q.Get("nonce"), q.Get("code_challenge")
	idp.mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?code=c&state="+url.QueryEscape(q.Get("state")), nil)
	req.Header.Set("X-Forwarded-For", source)
	for _, c := range start.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

// signInError is the sso_error a refused navigation carries back.
func signInError(rec *httptest.ResponseRecorder) string {
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		return ""
	}
	return loc.Query().Get("sso_error")
}

func assertGoogleRefused(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("callback = %d %s", rec.Code, rec.Body)
	}
	if cookieNamed(rec, api.SessionCookie) != nil {
		t.Fatalf("a refused Google sign-in set a session cookie: %d %q %v", rec.Code, rec.Header().Get("Location"), rec.Header().Values("Set-Cookie"))
	}
	if got := signInError(rec); !strings.Contains(got, want) {
		t.Fatalf("sso_error = %q, want it to contain %q (location %q)", got, want, rec.Header().Get("Location"))
	}
}

const neutral = "Sign in with Google isn't available for this Google account."

func TestGoogleSignInOffAnswers404(t *testing.T) {
	f := newFixture(t)
	// The probe answers 200 {"enabled": false}, so a signed-out page logs
	// no error on a deployment without the feature.
	if rec := f.oidcGet(t, "/api/v1/auth/google"); rec.Code != http.StatusOK || decode(t, rec.Body)["enabled"] != false {
		t.Errorf("GET /api/v1/auth/google = %d %s, want 200 enabled:false with the feature off", rec.Code, rec.Body)
	}
	for _, path := range []string{
		"/api/v1/auth/google/start", "/api/v1/auth/google/callback?code=x&state=y",
		"/api/v1/auth/google/choices",
	} {
		if rec := f.oidcGet(t, path); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 with the feature off", path, rec.Code)
		}
	}
	rec := f.idReq(t, http.MethodPost, "/api/v1/auth/google/choose", nil, map[string]string{"tenant": "alpha-bank"}, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST choose = %d, want 404", rec.Code)
	}
	// The workspace setting still reads, and says the platform is not set up.
	rec = f.do(t, http.MethodGet, "/api/v1/auth/google/setting", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("setting = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["configured"] != false || got["allowed"] != false || got["effective"] != false {
		t.Errorf("setting with the feature off = %v", got)
	}
}

func TestGoogleSignInAvailableWhenConfigured(t *testing.T) {
	f := newGoogleFixture(t, newGoogleTestIdP(t))
	if rec := f.oidcGet(t, "/api/v1/auth/google"); rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/google = %d", rec.Code)
	}
}

func TestGoogleSignInOneWorkspace(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)

	m := f.googleMember(t, f.tenantA.ID, "analyst")
	// Matched case-insensitively.
	rec := f.googleSignIn(t, idp, strings.ToUpper(m.Email))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/incidents" {
		t.Fatalf("callback = %d -> %q (%s)", rec.Code, rec.Header().Get("Location"), signInError(rec))
	}
	cookie := cookieNamed(rec, api.SessionCookie)
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	s := f.sessionInfo(t, cookie)
	if s["auth_method"] != "google" || s["role"] != "analyst" || s["tenant_id"] != f.tenantA.ID.String() ||
		s["email"] != m.Email {
		t.Errorf("session = %v", s)
	}
	// Google is not a second factor here.
	if mfa, _ := s["mfa"].(map[string]any); mfa["method"] != nil {
		t.Errorf("mfa = %v, want no method recorded", mfa)
	}
	if f.countAudit(t, "auth.signin") != 1 {
		t.Fatalf("auth.signin rows = %d, want 1", f.countAudit(t, "auth.signin"))
	}
	if d := f.lastAuditDetail(t, "auth.signin"); d["method"] != "google" || d["role"] != "analyst" {
		t.Errorf("auth.signin detail = %v", d)
	}
	// The state cookie is spent.
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "dlp_google" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the Google state cookie was not cleared")
	}
}

func TestGoogleSignInNeverChangesTheRole(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)
	for _, role := range []string{"admin", "auditor", "owner"} {
		before := f.googleMember(t, f.tenantA.ID, role)
		email := before.Email
		rec := f.googleSignIn(t, idp, email)
		if cookieNamed(rec, api.SessionCookie) == nil {
			t.Fatalf("%s: not signed in (%s)", email, signInError(rec))
		}
		if s := f.sessionInfo(t, cookieNamed(rec, api.SessionCookie)); s["role"] != before.Role {
			t.Errorf("%s: session role %v, want %s", email, s["role"], before.Role)
		}
		if after := f.userIn(t, email); after.Role != before.Role {
			t.Errorf("%s: role changed %s -> %s", email, before.Role, after.Role)
		}
	}
	if f.countAudit(t, "user.provision") != 0 {
		t.Error("a Google sign-in provisioned an account")
	}
}

func TestGoogleSignInRefusesBadTokens(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)
	m := f.googleMember(t, f.tenantA.ID, "analyst")
	const failed = "Sign-in with Google could not be completed."

	cases := []struct {
		name string
		set  func()
	}{
		{"unverified email", func() { v := false; idp.emailVerified = &v }},
		{"email_verified absent", func() { idp.emailVerified = nil }},
		{"wrong audience", func() { idp.audience = "someone-elses-client" }},
		{"wrong nonce", func() { idp.nonceOverride = "a-nonce-from-another-session" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := true
			idp.mu.Lock()
			idp.emailVerified, idp.audience, idp.nonceOverride = &v, "", ""
			tc.set()
			idp.mu.Unlock()
			assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), failed)
		})
	}
	if f.countAudit(t, "auth.signin") != 0 {
		t.Error("a refused sign-in was audited as a sign-in")
	}
}

func TestGoogleSignInNonMemberGetsTheNeutralRefusal(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)
	assertGoogleRefused(t, f.googleSignIn(t, idp, "stranger-"+uuid.NewString()[:8]+"@nowhere.example"), neutral)
}

func TestGoogleSignInRefusedWhenTheWorkspaceHasNotAllowedIt(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	m := f.googleMember(t, f.tenantA.ID, "analyst")
	// Never saved: off by default.
	assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), neutral)
	f.allowGoogle(t, f.tenantA.ID, true)
	f.allowGoogle(t, f.tenantA.ID, false)
	assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), neutral)
}

func TestGoogleSignInRespectsSSORequired(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)
	m := f.googleMember(t, f.tenantA.ID, "analyst")
	settings := store.DefaultIdentitySettings()
	settings.SSORequired = true
	if err := f.env.DB.PutIdentitySettings(t.Context(), f.tenantA.ID, uuid.Nil, settings); err != nil {
		t.Fatal(err)
	}
	// No IdP of its own that is Google: refused.
	assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), neutral)

	// A workspace IdP that is not Google: still refused.
	secret, err := oidc.SealSecret(context.Background(), f.sealer, "s")
	if err != nil {
		t.Fatal(err)
	}
	put := func(issuer string, domains []string) {
		if err := f.env.DB.PutOIDCConfig(t.Context(), store.OIDCConfig{
			TenantID: f.tenantA.ID, Issuer: issuer, ClientID: "own", ClientSecret: secret,
			AllowedDomains: domains, DefaultRole: "analyst",
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("https://login.microsoftonline.com/x/v2.0", nil)
	assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), neutral)

	// The workspace's own IdP is Google: the shared button is allowed, and
	// the workspace's own allowed domains still apply.
	put("https://accounts.google.com", []string{"other.example"})
	assertGoogleRefused(t, f.googleSignIn(t, idp, m.Email), neutral)
	put("https://accounts.google.com", []string{"alpha.example"})
	if rec := f.googleSignIn(t, idp, m.Email); cookieNamed(rec, api.SessionCookie) == nil {
		t.Fatalf("own issuer Google: not signed in (%s)", signInError(rec))
	}

	// The setting reports the same thing.
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/google/setting", "token-a").Body)
	if got["sso_required"] != true || got["own_provider"] != "google" || got["effective"] != true {
		t.Errorf("setting = %v", got)
	}
}

func TestGoogleSignInRefusesSuspendedRemovedAndServiceAccounts(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	f.allowGoogle(t, f.tenantA.ID, true)
	ctx := t.Context()

	suspended := f.googleMember(t, f.tenantA.ID, "analyst")
	if err := f.env.DB.SetUserDisabled(ctx, f.tenantA.ID, suspended.ID, true); err != nil {
		t.Fatal(err)
	}
	assertGoogleRefused(t, f.googleSignIn(t, idp, suspended.Email), neutral)

	removed := f.googleMember(t, f.tenantA.ID, "auditor")
	if err := f.env.DB.RemoveUser(ctx, f.tenantA.ID, removed.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	assertGoogleRefused(t, f.googleSignIn(t, idp, removed.Email), neutral)

	robot := f.googleMember(t, f.tenantA.ID, "admin")
	if _, err := f.env.AdminConn(t).Exec(ctx, `update users set is_service_account = true where id = $1`, robot.ID); err != nil {
		t.Fatal(err)
	}
	assertGoogleRefused(t, f.googleSignIn(t, idp, robot.Email), neutral)
}

func TestGoogleSignInTwoWorkspacesGetTheChooser(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	ctx := t.Context()
	gamma := f.env.NewTenant(t, "gamma-coop")
	email := "both-" + uuid.NewString()[:8] + "@shared.example"
	for _, m := range []struct {
		tenant uuid.UUID
		role   string
	}{{f.tenantA.ID, "analyst"}, {f.tenantB.ID, "auditor"}, {gamma.ID, "admin"}} {
		if _, err := f.env.DB.CreateUser(ctx, store.User{TenantID: m.tenant, Email: email, Role: m.role}); err != nil {
			t.Fatal(err)
		}
	}
	f.allowGoogle(t, f.tenantA.ID, true)
	f.allowGoogle(t, f.tenantB.ID, true)
	// gamma has not allowed Google: never offered.

	rec := f.googleSignIn(t, idp, email)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/?google_choose=1" {
		t.Fatalf("callback = %d -> %q (%s)", rec.Code, rec.Header().Get("Location"), signInError(rec))
	}
	if cookieNamed(rec, api.SessionCookie) != nil {
		t.Fatal("a sign-in with a choice to make set a session before the choice")
	}
	choice := cookieNamed(rec, "dlp_google_choice")
	if choice == nil || !choice.HttpOnly || choice.Path != "/api/v1/auth/google" {
		t.Fatalf("choice cookie = %+v", choice)
	}

	list := f.idReq(t, http.MethodGet, "/api/v1/auth/google/choices", choice, nil,
		map[string]string{"X-Forwarded-For": "test-" + uuid.NewString()})
	if list.Code != http.StatusOK {
		t.Fatalf("choices = %d %s", list.Code, list.Body)
	}
	var out struct {
		Email      string `json:"email"`
		Workspaces []struct {
			Slug string `json:"slug"`
		} `json:"workspaces"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	slugs := []string{}
	for _, w := range out.Workspaces {
		slugs = append(slugs, w.Slug)
	}
	if out.Email != email || len(slugs) != 2 || strings.Contains(strings.Join(slugs, ","), gamma.Slug) {
		t.Fatalf("choices = %+v, want alpha and beta only", out)
	}

	// A workspace the choice does not list is refused, neutrally.
	bad := f.idReq(t, http.MethodPost, "/api/v1/auth/google/choose", choice,
		map[string]string{"tenant": gamma.Slug}, map[string]string{"X-Forwarded-For": "test-" + uuid.NewString()})
	if bad.Code != http.StatusForbidden || cookieNamed(bad, api.SessionCookie) != nil {
		t.Fatalf("choose gamma = %d %s", bad.Code, bad.Body)
	}
	// A cross-site POST cannot spend the choice.
	cross := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google/choose",
		bytes.NewReader([]byte(`{"tenant":"`+f.tenantB.Slug+`"}`)))
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	cross.AddCookie(choice)
	crossRec := httptest.NewRecorder()
	f.server.ServeHTTP(crossRec, cross)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site choose = %d", crossRec.Code)
	}

	ok := f.idReq(t, http.MethodPost, "/api/v1/auth/google/choose", choice,
		map[string]string{"tenant": f.tenantB.Slug}, map[string]string{"X-Forwarded-For": "test-" + uuid.NewString()})
	if ok.Code != http.StatusOK {
		t.Fatalf("choose beta = %d %s", ok.Code, ok.Body)
	}
	if got := decode(t, ok.Body); got["redirect_to"] != "/incidents" {
		t.Errorf("redirect_to = %v", got["redirect_to"])
	}
	session := cookieNamed(ok, api.SessionCookie)
	if session == nil {
		t.Fatal("no session after choosing")
	}
	s := f.sessionInfo(t, session)
	if s["tenant_id"] != f.tenantB.ID.String() || s["role"] != "auditor" || s["auth_method"] != "google" {
		t.Errorf("session = %v", s)
	}
	var n int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'auth.signin' and detail::jsonb->>'method' = 'google'`,
		f.tenantB.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("tenant B auth.signin rows = %d (%v), want 1", n, err)
	}
	if f.countAudit(t, "auth.signin") != 0 {
		t.Error("choosing beta wrote a sign-in row in alpha")
	}
}

func TestGoogleChooserRefusesAForgedCookie(t *testing.T) {
	f := newGoogleFixture(t, newGoogleTestIdP(t))
	rec := f.idReq(t, http.MethodGet, "/api/v1/auth/google/choices",
		&http.Cookie{Name: "dlp_google_choice", Value: "forged"}, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged choice = %d", rec.Code)
	}
}

func TestGoogleStartIsRateLimited(t *testing.T) {
	f := newGoogleFixture(t, newGoogleTestIdP(t))
	source := "test-" + uuid.NewString()
	for i := 0; i < 25; i++ {
		rec := f.oidcGetFrom(t, "/api/v1/auth/google/start", source)
		if containsRateLimitMessage(rec.Header().Get("Location")) {
			return
		}
	}
	t.Fatal("never rate limited across 25 starts")
}

func TestGoogleCallbackIsRateLimited(t *testing.T) {
	f := newGoogleFixture(t, newGoogleTestIdP(t))
	source := "test-" + uuid.NewString()
	for i := 0; i < 25; i++ {
		rec := f.oidcGetFrom(t, "/api/v1/auth/google/callback?code=x&state=y", source)
		if containsRateLimitMessage(rec.Header().Get("Location")) {
			return
		}
	}
	t.Fatal("never rate limited across 25 callbacks")
}

func TestGoogleSettingIsAdminOnlyStepUpAndAudited(t *testing.T) {
	f := newGoogleFixture(t, newGoogleTestIdP(t))
	body := map[string]any{"allowed": true}

	// An analyst may not.
	if rec := f.bearerJSON(t, http.MethodPut, "/api/v1/auth/google/setting", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst PUT = %d", rec.Code)
	}
	// A console session without a fresh second factor is asked for one.
	cookie := f.signIn(t, "token-a")
	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/google/setting", cookie, body, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("PUT without step-up = %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "signin.google_allowed") != 0 {
		t.Fatal("a refused save was audited")
	}
	// Bearer credentials carry no session to step up (requireStepUp).
	rec = f.bearerJSON(t, http.MethodPut, "/api/v1/auth/google/setting", "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["allowed"] != true || got["configured"] != true || got["effective"] != true {
		t.Errorf("after save = %v", got)
	}
	if d := f.lastAuditDetail(t, "signin.google_allowed"); d["allowed"] != true || d["was"] != false {
		t.Errorf("audit = %v", d)
	}

	// Tenant isolation: beta's switch is its own, and still off.
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/google/setting", "token-b").Body)
	if got["allowed"] != false {
		t.Errorf("tenant B sees allowed = %v after tenant A turned it on", got["allowed"])
	}
	if s, _ := f.env.DB.GoogleSignInSettingFor(t.Context(), f.tenantB.ID); s.Allowed {
		t.Error("tenant B's stored setting changed")
	}
}

func TestGoogleSignInStaysInsideTheMatchedTenant(t *testing.T) {
	idp := newGoogleTestIdP(t)
	f := newGoogleFixture(t, idp)
	// Only alpha allows Google; beta's admin cannot get in through it, and
	// alpha allowing it does not reach beta's members.
	f.allowGoogle(t, f.tenantA.ID, true)
	beta := f.googleMember(t, f.tenantB.ID, "admin")
	assertGoogleRefused(t, f.googleSignIn(t, idp, beta.Email), neutral)

	f.allowGoogle(t, f.tenantB.ID, true)
	rec := f.googleSignIn(t, idp, beta.Email)
	session := cookieNamed(rec, api.SessionCookie)
	if session == nil {
		t.Fatalf("beta admin not signed in (%s)", signInError(rec))
	}
	if s := f.sessionInfo(t, session); s["tenant_id"] != f.tenantB.ID.String() {
		t.Errorf("session tenant = %v, want beta", s["tenant_id"])
	}
	// The beta session reads beta, not alpha.
	if got := decode(t, f.idReq(t, http.MethodGet, "/api/v1/auth/google/setting", session, nil, nil).Body); got["allowed"] != true {
		t.Errorf("beta session reads setting %v", got)
	}
}

// bearerJSON sends a JSON body with a bearer token.
func (f *fixture) bearerJSON(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}
