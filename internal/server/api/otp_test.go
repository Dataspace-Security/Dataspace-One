package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Sign-in with an emailed one-time code -- the third way in, alongside SSO
// and the development token, for a user who already has an account.

// otpPost posts to an unauthenticated OTP endpoint from a fresh source
// address on every call. Both OTP endpoints are rate limited by source, the
// same as POST /api/v1/session, and login_rate_limits outlives any one test
// under DLP_TEST_DATABASE_URL -- a fixed or shared address here would let
// one test's attempts count against another's budget. Tests that mean to
// exercise the rate limit itself use otpPostFrom with one address held
// constant across the calls that are supposed to collide.
func (f *fixture) otpPost(t *testing.T, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return f.otpPostFrom(t, path, "test-"+uuid.NewString(), body)
}

func (f *fixture) otpPostFrom(t *testing.T, path, sourceIP string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
	req.Header.Set("X-Forwarded-For", sourceIP)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestRequestOTPSendsACodeForAnExistingUser(t *testing.T) {
	f := newFixture(t)

	rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if f.mailer.count() != 1 {
		t.Fatalf("mailer sent %d messages, want 1", f.mailer.count())
	}
	sent, _ := f.mailer.last()
	if sent.To != "admin@alpha.example" {
		t.Errorf("sent to %q, want admin@alpha.example", sent.To)
	}
}

// TestRequestOTPDoesNotRevealWhetherTheAddressExists: the response, and the
// status code, must be identical for an address with no account -- this
// endpoint is unauthenticated and reachable by anyone.
func TestRequestOTPDoesNotRevealWhetherTheAddressExists(t *testing.T) {
	f := newFixture(t)

	known := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})
	unknown := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "nobody-here@alpha.example",
	})

	if known.Code != unknown.Code {
		t.Fatalf("status for a known address (%d) differs from an unknown one (%d)", known.Code, unknown.Code)
	}
	if known.Body.String() != unknown.Body.String() {
		t.Errorf("response body for a known address (%s) differs from an unknown one (%s)",
			known.Body, unknown.Body)
	}
	if f.mailer.count() != 1 {
		t.Fatalf("mailer sent %d messages, want exactly 1 (only the known address)", f.mailer.count())
	}
}

// TestRequestOTPRequiresConfiguration: a deployment with no SMTP relay
// reports the endpoint unavailable rather than pretending to have sent
// something nobody will receive.
func TestRequestOTPRequiresConfiguration(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "no-mailer")
	server := api.New(env.DB, api.Options{Log: slog.New(slog.DiscardHandler)})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/otp/request",
		strings.NewReader(`{"tenant":"`+tenant.Slug+`","email":"admin@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}

// extractCode pulls the six-digit code out of the mailer's last message --
// tests act as the user reading their email, not as anything with database
// access to the hash.
func extractCode(t *testing.T, body string) string {
	t.Helper()
	for _, word := range strings.Fields(body) {
		word = strings.Trim(word, ".,")
		if len(word) == 6 {
			allDigits := true
			for _, r := range word {
				if r < '0' || r > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return word
			}
		}
	}
	t.Fatalf("no six-digit code found in message: %q", body)
	return ""
}

func TestVerifyOTPSignsInWithTheCorrectCode(t *testing.T) {
	f := newFixture(t)

	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})
	sent, ok := f.mailer.last()
	if !ok {
		t.Fatal("no code was sent")
	}
	code := extractCode(t, sent.Body)

	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": code,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if cookie := findCookie(rec.Result().Cookies(), api.SessionCookie); cookie == nil {
		t.Error("no session cookie was set")
	}

	body := decode(t, rec.Body)
	if body["email"] != "admin@alpha.example" {
		t.Errorf("session email = %v, want admin@alpha.example", body["email"])
	}
}

func TestVerifyOTPRejectsTheWrongCode(t *testing.T) {
	f := newFixture(t)

	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})

	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": "000000",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	if cookie := findCookie(rec.Result().Cookies(), api.SessionCookie); cookie != nil {
		t.Error("a session cookie was set for a wrong code")
	}
}

// TestVerifyOTPUnknownAddressLooksLikeAWrongCode: the same 401, with no way
// to distinguish "no such user" from "wrong code" -- the same discipline
// handleRequestOTP applies to the request side.
func TestVerifyOTPUnknownAddressLooksLikeAWrongCode(t *testing.T) {
	f := newFixture(t)

	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "nobody-here@alpha.example", "code": "123456",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestVerifyOTPCodeCannotBeReused(t *testing.T) {
	f := newFixture(t)

	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})
	sent, _ := f.mailer.last()
	code := extractCode(t, sent.Body)

	first := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": code,
	})
	if first.Code != http.StatusCreated {
		t.Fatalf("first verify status = %d: %s", first.Code, first.Body)
	}

	second := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": code,
	})
	if second.Code != http.StatusUnauthorized {
		t.Errorf("second verify status = %d, want 401 -- a code must not work twice", second.Code)
	}
}

// TestOTPRequestIsRateLimited: the request endpoint has its own budget,
// independent of POST /api/v1/session's -- otpRequestRateLimitMax, checked
// directly rather than by looping an unbounded number of times.
func TestOTPRequestIsRateLimited(t *testing.T) {
	f := newFixture(t)
	source := "test-" + uuid.NewString()

	limited := false
	for i := 0; i < 20; i++ {
		rec := f.otpPostFrom(t, "/api/v1/auth/otp/request", source, map[string]any{
			"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
		})
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d: %s", i, rec.Code, rec.Body)
		}
	}
	if !limited {
		t.Fatal("never got rate limited across 20 requests")
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// TestOTPSignInAcceptsTheWorkspaceName: people type the name they know their
// workspace by. "QA Operator Demo" for a workspace whose identifier is
// qa-operator-demo used to match no tenant, so -- by design, silently -- no
// code was ever sent. The code must now be sent, and verifying it with the
// same typed name must sign in.
func TestOTPSignInAcceptsTheWorkspaceName(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	unique := store.NewID().String()[24:] // the random tail: v7 ids share their leading timestamp digits
	name := "QA Operator Demo " + unique

	tenant, err := f.env.DB.CreateTenant(ctx, "ws-"+store.NewID().String(), name, "saas")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "owner@qa.example", Role: "owner",
	}); err != nil {
		t.Fatal(err)
	}

	typed := strings.ToLower(name) // and in a different case from the stored name
	rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{"tenant": typed, "email": "owner@qa.example"})
	if rec.Code != http.StatusOK {
		t.Fatalf("request status = %d: %s", rec.Code, rec.Body)
	}
	sent, ok := f.mailer.last()
	if !ok || sent.To != "owner@qa.example" {
		t.Fatalf("no code was sent to owner@qa.example for organisation %q (sent=%v, to=%q)", typed, ok, sent.To)
	}

	rec = f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": typed, "email": "owner@qa.example", "code": extractCode(t, sent.Body),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify status = %d: %s", rec.Code, rec.Body)
	}
}

// TestRequestOTPAcceptsTheSlugInAnyCase: "Alpha-Bank-..." is alpha-bank-...
func TestRequestOTPAcceptsTheSlugInAnyCase(t *testing.T) {
	f := newFixture(t)

	rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": strings.ToUpper(f.tenantA.Slug), "email": "admin@alpha.example",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if f.mailer.count() != 1 {
		t.Fatalf("mailer sent %d messages, want 1", f.mailer.count())
	}
}

// TestRequestOTPDoesNotRevealWhetherTheOrganisationExists: resolving names
// must not turn the endpoint into a way to learn which workspaces exist -- an
// organisation that resolves to nothing gets the very same answer.
func TestRequestOTPDoesNotRevealWhetherTheOrganisationExists(t *testing.T) {
	f := newFixture(t)

	known := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	})
	unknown := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": "No Such Workspace " + uuid.NewString(), "email": "admin@alpha.example",
	})
	if known.Code != unknown.Code || known.Body.String() != unknown.Body.String() {
		t.Fatalf("known organisation answered %d %s, unknown one %d %s",
			known.Code, known.Body, unknown.Code, unknown.Body)
	}
	if f.mailer.count() != 1 {
		t.Errorf("mailer sent %d messages, want 1 (none for the unknown organisation)", f.mailer.count())
	}
}
