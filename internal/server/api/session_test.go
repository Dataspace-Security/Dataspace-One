package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// signIn exchanges a verifier token for a session cookie, the way the console
// does at the login form.
//
// X-Forwarded-For is a fresh random value on every call: POST /api/v1/session
// is rate-limited per client IP, login_rate_limits is not tenant-scoped, and
// every test in this package's binary shares one database that outlives any
// one `go test` invocation (including a repeat under -count=N, which reruns
// the same test name in the same process). A key built from anything less
// than a fresh value per call -- a test's name, a process-lifetime salt --
// eventually collides with a bucket an earlier call or an earlier run already
// spent, and trips the limit on whichever caller happened to go second rather
// than on anything either one did wrong.
func (f *fixture) signIn(t *testing.T, token string) *http.Cookie {
	t.Helper()

	body, _ := json.Marshal(map[string]string{"token": token})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("sign in: status %d, body %s", rec.Code, rec.Body)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == api.SessionCookie {
			return cookie
		}
	}
	t.Fatal("sign in returned no session cookie")
	return nil
}

// withCookie issues a request authenticated by a session cookie.
func (f *fixture) withCookie(t *testing.T, method, path string, cookie *http.Cookie, fetchSite string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// --- Sign in / out --------------------------------------------------------

func TestSignInIssuesAnHttpOnlyCookie(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	if !cookie.HttpOnly {
		t.Error("the session cookie is readable by script; an injected script could take it")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("Path = %q, want /", cookie.Path)
	}
	if cookie.Value == "" {
		t.Error("the cookie carries no value")
	}
	if cookie.Value == "token-a" {
		t.Error("the session cookie is the credential that was presented")
	}
}

// TestSessionCookieIsSecureBehindAReverseProxy guards the fix for a real gap
// found in review: the console listener itself never terminates TLS (every
// documented deployment puts Caddy or nginx in front of it and forwards
// plain HTTP -- see deploy/production/ and deploy/airgap/), so a cookie
// whose Secure flag is set from r.TLS alone is never Secure in production.
// The fix is requestIsHTTPS (helpers.go), which also honours
// X-Forwarded-Proto; this proves both halves of that behaviour.
func TestSessionCookieIsSecureBehindAReverseProxy(t *testing.T) {
	f := newFixture(t)

	signInWithProto := func(t *testing.T, proto string) *http.Cookie {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": "token-a"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("sign in: status %d, body %s", rec.Code, rec.Body)
		}
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == api.SessionCookie {
				return cookie
			}
		}
		t.Fatal("sign in returned no session cookie")
		return nil
	}

	// No forwarded scheme and no direct TLS (httptest never sets r.TLS): the
	// honest answer for a request that, as far as this process can tell,
	// arrived over plain HTTP.
	if cookie := signInWithProto(t, ""); cookie.Secure {
		t.Error("Secure is set with no evidence of TLS anywhere on the path")
	}

	// What every documented deployment's reverse proxy actually sends: the
	// backend never sees r.TLS, only this header.
	if cookie := signInWithProto(t, "https"); !cookie.Secure {
		t.Error("Secure is not set despite X-Forwarded-Proto: https; the session " +
			"cookie would be sent over plain HTTP on every deployment this repo documents")
	}

	// Case-insensitive, per RFC 7230's header-value rule and the fact that
	// proxies disagree on casing here.
	if cookie := signInWithProto(t, "HTTPS"); !cookie.Secure {
		t.Error("X-Forwarded-Proto comparison is not case-insensitive")
	}
}

func TestSignInRejectsABadToken(t *testing.T) {
	f := newFixture(t)

	body, _ := json.Marshal(map[string]string{"token": "not-a-real-token"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(body))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == api.SessionCookie && cookie.Value != "" {
			t.Error("a failed sign-in issued a session cookie")
		}
	}
}

func TestSessionCookieAuthenticatesRequests(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := decode(t, rec.Body)["id"]; got != f.tenantA.ID.String() {
		t.Errorf("tenant = %v, want %v", got, f.tenantA.ID)
	}
}

func TestWhoAmIReportsTheSignedInUser(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	body := decode(t, rec.Body)
	if body["email"] != "admin@alpha.example" {
		t.Errorf("email = %v", body["email"])
	}
	if body["role"] != "admin" {
		t.Errorf("role = %v, want admin", body["role"])
	}
}

// GET /api/v1/session once answered "expires_at":"0001-01-01T00:00:00Z" for
// every caller: the handler built its response from the principal, which did
// not carry the session's expiry. A cookie session reports its real expiry;
// a bearer caller, which has no session, reports none.
func TestWhoAmIReportsWhenTheSessionEnds(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	raw, _ := decode(t, rec.Body)["expires_at"].(string)
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("expires_at = %q, want a timestamp: %v", raw, err)
	}
	if !at.After(time.Now()) {
		t.Errorf("expires_at = %v, want a time in the future", at)
	}

	bearer := f.do(t, http.MethodGet, "/api/v1/session", "token-a")
	if bearer.Code != http.StatusOK {
		t.Fatalf("bearer status = %d, want 200", bearer.Code)
	}
	if got, present := decode(t, bearer.Body)["expires_at"]; present {
		t.Errorf("bearer caller got expires_at = %v, want the field absent", got)
	}
}

func TestSignOutRevokesTheSession(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	if rec := f.withCookie(t, http.MethodDelete, "/api/v1/session", cookie, "same-origin"); rec.Code != http.StatusOK {
		t.Fatalf("sign out: status %d", rec.Code)
	}

	// The same cookie must stop working immediately, not at expiry.
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "same-origin"); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d after sign out, want 401", rec.Code)
	}
}

func TestUnknownCookieIsRejected(t *testing.T) {
	f := newFixture(t)

	forged := &http.Cookie{Name: api.SessionCookie, Value: "nonsense"}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", forged, "same-origin"); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// --- CSRF -----------------------------------------------------------------

// TestCrossSiteStateChangeIsRefused is why the cookie can be SameSite=Lax
// rather than Strict: Lax keeps deep links from email working, and this check
// covers what Lax alone does not.
func TestCrossSiteStateChangeIsRefused(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	for _, site := range []string{"cross-site", "same-site"} {
		rec := f.withCookie(t, http.MethodDelete, "/api/v1/session", cookie, site)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Sec-Fetch-Site %q: status = %d, want 403", site, rec.Code)
		}
	}
}

// TestSafeMethodsAreNotBlockedCrossSite: a GET carrying an ambient cookie
// changes nothing, and refusing it would break following a link into the
// console.
func TestSafeMethodsAreNotBlockedCrossSite(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "cross-site"); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a cross-site GET", rec.Code)
	}
}

// TestStateChangeWithNoOriginHeadersIsRefused: a stripped header set cannot be
// told apart from a hostile one, so a cookie-authenticated write is refused.
func TestStateChangeWithNoOriginHeadersIsRefused(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	if rec := f.withCookie(t, http.MethodDelete, "/api/v1/session", cookie, ""); rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestOriginHeaderIsAcceptedWhenItMatches(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/session", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://"+req.Host)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a matching Origin", rec.Code)
	}
}

// TestBearerTokensSkipTheCSRFCheck: a bearer credential is never sent
// automatically by a browser, so there is no cross-site request to forge.
func TestBearerTokensSkipTheCSRFCheck(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "scripted", "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Errorf("status = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

// --- Isolation and lifecycle ----------------------------------------------

// TestSessionsAreTenantScoped: the cookie is what establishes which tenant the
// caller is in, so this is the console's equivalent of resolving a device
// certificate.
func TestSessionsAreTenantScoped(t *testing.T) {
	f := newFixture(t)

	cookieA := f.signIn(t, "token-a")
	cookieB := f.signIn(t, "token-b")

	for _, tc := range []struct {
		cookie *http.Cookie
		want   string
	}{
		{cookieA, f.tenantA.ID.String()},
		{cookieB, f.tenantB.ID.String()},
	} {
		rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", tc.cookie, "same-origin")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		if got := decode(t, rec.Body)["id"]; got != tc.want {
			t.Errorf("tenant = %v, want %v", got, tc.want)
		}
	}
}

// TestDisablingAUserEndsTheirSession: the role and enabled flag are read on
// every lookup rather than copied into the session at sign-in, so revoking
// access takes effect on the next request instead of at expiry.
func TestDisablingAUserEndsTheirSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.signIn(t, "token-a")

	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "same-origin"); rec.Code != http.StatusOK {
		t.Fatalf("setup: status %d", rec.Code)
	}

	err := f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update users set disabled = true where email = $1`,
			"admin@alpha.example")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "same-origin"); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d for a disabled user, want 401", rec.Code)
	}
}

func TestExpiredSessionsAreRejectedAndSwept(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.signIn(t, "token-a")

	err := f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update sessions set expires_at = now() - interval '1 hour'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if rec := f.withCookie(t, http.MethodGet, "/api/v1/tenant", cookie, "same-origin"); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d for an expired session, want 401", rec.Code)
	}

	n, err := f.env.DB.DeleteExpiredSessions(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("the expiry sweep removed nothing")
	}
}

// --- Rate limiting ----------------------------------------------------------

// postSessionFrom posts a raw sign-in attempt from a given (fake) client IP,
// bypassing f.signIn's own per-test isolation so these tests can put several
// attempts deliberately in the same bucket.
func (f *fixture) postSessionFrom(t *testing.T, ip, token string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": token})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-For", ip)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// TestLoginAttemptsAreThrottledPastTheLimit: the point of the feature. A
// caller who keeps guessing from one source is refused before they can keep
// guessing forever, whatever the credential itself checks out as -- the
// throttle counts requests to the endpoint, not failures, so it also bounds a
// caller flooding it with well-formed nonsense.
func TestLoginAttemptsAreThrottledPastTheLimit(t *testing.T) {
	f := newFixture(t)
	f.server.SetLoginRateLimit(time.Minute, 3)
	ip := "test-" + uuid.NewString()

	for i := 1; i <= 3; i++ {
		rec := f.postSessionFrom(t, ip, "not-a-real-token")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401 (still under the limit)", i, rec.Code)
		}
	}

	rec := f.postSessionFrom(t, ip, "not-a-real-token")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th attempt: status %d, want 429", rec.Code)
	}
	if retry := rec.Header().Get("Retry-After"); retry == "" {
		t.Error("a 429 with no Retry-After gives the caller nothing to back off by")
	}

	// And a *correct* credential from the same source is refused too -- the
	// limit is on the endpoint, not on wrong answers, so it cannot be routed
	// around by an attacker who eventually guesses right.
	rec = f.postSessionFrom(t, ip, "token-a")
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("a valid token from a throttled source got %d, want 429", rec.Code)
	}
}

// TestLoginRateLimitIsPerSource: tripping the limit for one caller must not
// lock out everyone else who happens to sign in around the same time --
// that would turn a single attacker into a denial of service against every
// legitimate user.
func TestLoginRateLimitIsPerSource(t *testing.T) {
	f := newFixture(t)
	f.server.SetLoginRateLimit(time.Minute, 2)

	attacker := "test-" + uuid.NewString()
	for range 3 {
		f.postSessionFrom(t, attacker, "not-a-real-token")
	}
	if rec := f.postSessionFrom(t, attacker, "token-a"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("setup: attacker source status = %d, want 429", rec.Code)
	}

	other := "test-" + uuid.NewString()
	rec := f.postSessionFrom(t, other, "token-a")
	if rec.Code != http.StatusCreated {
		t.Errorf("a different source got %d, want 201 -- one throttled caller blocked another",
			rec.Code)
	}
}

// TestSessionTokenIsStoredHashed: a database dump must not yield working
// console sessions.
func TestSessionTokenIsStoredHashed(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	// A superuser connection, so this sees every tenant's sessions -- which is
	// what makes the second assertion meaningful.
	conn := f.env.AdminConn(t)
	ctx := context.Background()

	var matching int
	if err := conn.QueryRow(ctx,
		`select count(*) from sessions where token_hash = $1`,
		store.HashSessionToken(cookie.Value)).Scan(&matching); err != nil {
		t.Fatal(err)
	}
	if matching != 1 {
		t.Errorf("found %d sessions for the issued cookie, want exactly 1", matching)
	}

	// No session row anywhere holds the cookie value itself.
	var plaintext int
	if err := conn.QueryRow(ctx,
		`select count(*) from sessions where token_hash = $1`,
		[]byte(cookie.Value)).Scan(&plaintext); err != nil {
		t.Fatal(err)
	}
	if plaintext != 0 {
		t.Error("a session token is stored in plaintext")
	}
}
