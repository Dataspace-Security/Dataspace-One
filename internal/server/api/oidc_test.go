package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// oidcGet issues an unauthenticated GET against an OIDC navigation endpoint
// from a fresh source address on every call -- the GET equivalent of
// otpPost, for the same reason: login_rate_limits outlives one test under
// DLP_TEST_DATABASE_URL, so a fixed address would let one test's attempts
// count against another's budget.
func (f *fixture) oidcGet(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	return f.oidcGetFrom(t, path, "test-"+uuid.NewString())
}

func (f *fixture) oidcGetFrom(t *testing.T, path, sourceIP string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Forwarded-For", sourceIP)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// TestOIDCCallbackClearsTheStateCookieInTheResponse: the clear used to be a
// defer that ran after the redirect had been written, so the browser never
// saw it. Every outcome, failures included, must carry the expiring cookie.
func TestOIDCCallbackClearsTheStateCookieInTheResponse(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{
		"/api/v1/auth/oidc/callback?error=access_denied",
		"/api/v1/auth/oidc/callback?code=x&state=y",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
		req.AddCookie(&http.Cookie{Name: "dlp_oidc", Value: "sealed-state"})
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: status = %d, want 302", path, rec.Code)
		}
		cleared := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == "dlp_oidc" && c.MaxAge < 0 && c.Path == "/api/v1/auth/oidc" {
				cleared = true
			}
		}
		if !cleared {
			t.Errorf("%s: the state cookie was not cleared; Set-Cookie = %q", path, rec.Header().Values("Set-Cookie"))
		}
	}
}

// TestOIDCConfigNeverReturnsANullDomainsList: a never-configured tenant reads
// its own OIDC config before anyone has ever set one, and the console's own
// SSOCard treats `allowed_domains` as an array unconditionally
// (`data.allowed_domains.join(", ")`). A Go nil slice marshals to JSON
// `null`, not `[]`, and that crashed the whole settings page with an
// uncaught TypeError in a real browser -- found by loading it, not by any
// test, because none existed for this endpoint at all.
func TestOIDCConfigNeverReturnsANullDomainsList(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/auth/oidc/config", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	got := decode(t, rec.Body)
	domains, ok := got["allowed_domains"].([]any)
	if !ok {
		t.Fatalf("allowed_domains = %v (%T), want a JSON array, not null",
			got["allowed_domains"], got["allowed_domains"])
	}
	if len(domains) != 0 {
		t.Errorf("allowed_domains = %v, want empty for a never-configured tenant", domains)
	}
}

// TestOIDCStartIsRateLimited: Start is unauthenticated and, when SSO is
// configured, triggers IdP discovery on a cache miss -- an unthrottled
// caller could force repeated outbound calls to a customer's identity
// provider. The fixture never configures OIDC, so every call up to the
// budget redirects with "not configured"; what this test checks is that the
// budget itself is enforced rather than that sign-in succeeds, the same
// split TestOTPRequestIsRateLimited draws for the mailer-backed endpoint.
func TestOIDCStartIsRateLimited(t *testing.T) {
	f := newFixture(t)
	source := "test-" + uuid.NewString()

	limited := false
	for i := 0; i < 25; i++ {
		rec := f.oidcGetFrom(t, "/api/v1/auth/oidc/start", source)
		if rec.Code != http.StatusFound {
			t.Fatalf("request %d: status = %d, want 302", i, rec.Code)
		}
		if loc := rec.Header().Get("Location"); containsRateLimitMessage(loc) {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("never got rate limited across 25 requests")
	}
}

// TestOIDCCallbackIsRateLimited: Callback always calls Complete when SSO is
// configured, which exchanges whatever code and state the caller supplies
// for a token at the tenant's real identity provider -- the expensive,
// externally-visible call this throttle exists to bound. Checked the same
// way Start's is: the budget trips, independently of whether SSO happens
// to be configured in this fixture.
func TestOIDCCallbackIsRateLimited(t *testing.T) {
	f := newFixture(t)
	source := "test-" + uuid.NewString()

	limited := false
	for i := 0; i < 25; i++ {
		rec := f.oidcGetFrom(t, "/api/v1/auth/oidc/callback?code=x&state=y", source)
		if rec.Code != http.StatusFound {
			t.Fatalf("request %d: status = %d, want 302", i, rec.Code)
		}
		if loc := rec.Header().Get("Location"); containsRateLimitMessage(loc) {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("never got rate limited across 25 requests")
	}
}

// TestOIDCCallbackRateLimitIsIndependentPerSource: the same discipline
// TestLoginRateLimitIsPerSource and the enroll/OTP throttles all check --
// one source tripping its budget must not cost a different source any of
// its own.
func TestOIDCCallbackRateLimitIsIndependentPerSource(t *testing.T) {
	f := newFixture(t)
	sourceA := "test-" + uuid.NewString()

	for i := 0; i < 25; i++ {
		rec := f.oidcGetFrom(t, "/api/v1/auth/oidc/callback?code=x&state=y", sourceA)
		if loc := rec.Header().Get("Location"); containsRateLimitMessage(loc) {
			break
		}
		if i == 24 {
			t.Fatal("source A never got rate limited across 25 requests")
		}
	}

	// A fresh source must not already be rate limited.
	rec := f.oidcGet(t, "/api/v1/auth/oidc/callback?code=x&state=y")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); containsRateLimitMessage(loc) {
		t.Errorf("a fresh source was rate limited by source A's attempts: Location = %q", loc)
	}
}

func containsRateLimitMessage(location string) bool {
	return strings.Contains(location, "Too")
}
