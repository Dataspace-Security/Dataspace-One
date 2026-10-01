package api_test

import (
	"net/http"
	"testing"
	"time"
)

// Throttling every authenticated console endpoint, not just session/OTP/OIDC.
//
// docs/features/13-production-readiness-operations.md's "Rate limiting"
// entry named this gap explicitly: those four endpoints had their own
// throttle, and "every other console endpoint" did not. These tests are
// about the shared budget authenticate's checkAPIRateLimit enforces for
// everything else -- the device-list endpoint stands in for any of them,
// since the check runs in the middleware before a handler is ever reached.

// TestAPIRequestsAreThrottledPastTheLimit: the point of the feature. A
// caller who keeps calling from one credential is refused before they can
// keep calling forever, whatever endpoint they are calling -- the throttle
// counts requests against the principal, not against any one route.
func TestAPIRequestsAreThrottledPastTheLimit(t *testing.T) {
	f := newFixture(t)
	f.server.SetAPIRateLimit(time.Minute, 3)

	for i := 1; i <= 3; i++ {
		rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: status %d, want 200 (still under the limit): %s", i, rec.Code, rec.Body)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th attempt: status %d, want 429: %s", rec.Code, rec.Body)
	}
	if retry := rec.Header().Get("Retry-After"); retry == "" {
		t.Error("a 429 with no Retry-After gives the caller nothing to back off by")
	}
}

// TestAPIRateLimitIsPerCaller: tripping the limit for one user must not lock
// out everyone else signed in to the same tenant -- that would turn one
// busy or misbehaving client into a denial of service against every other
// analyst.
func TestAPIRateLimitIsPerCaller(t *testing.T) {
	f := newFixture(t)
	f.server.SetAPIRateLimit(time.Minute, 2)

	for range 3 {
		f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("setup: throttled caller status = %d, want 429", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Errorf("a different caller got %d, want 200 -- one throttled user blocked another",
			rec.Code)
	}
}

// TestAPIRateLimitSharesABudgetAcrossEndpoints: the budget belongs to the
// caller, not to any one route. Spreading the same volume of calls across
// several endpoints must trip the same limit a single hammered endpoint
// would -- otherwise the throttle is trivially routed around by varying
// which endpoint each call hits.
func TestAPIRateLimitSharesABudgetAcrossEndpoints(t *testing.T) {
	f := newFixture(t)
	f.server.SetAPIRateLimit(time.Minute, 3)

	routes := []string{"/api/v1/devices", "/api/v1/incidents", "/api/v1/events"}
	for i, route := range routes {
		rec := f.do(t, http.MethodGet, route, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("call %d (%s): status %d, want 200: %s", i+1, route, rec.Code, rec.Body)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th call, a 4th distinct endpoint: status %d, want 429 -- the budget did not "+
			"follow the caller across routes", rec.Code)
	}
}

// TestAPIRateLimitAppliesToServiceAccountTokens: a service-account token is
// authenticated the same way a session is, just through a different branch
// of authenticate -- the throttle must not be something only session-cookie
// callers can trip.
func TestAPIRateLimitAppliesToServiceAccountTokens(t *testing.T) {
	f := newFixture(t)
	// Minted while the budget is still the package default, so setting up
	// the service account does not itself spend the low budget this test
	// is about to impose on its token.
	_, token := f.createServiceAccount(t, "ratelimit-test@alpha.example", "analyst")
	f.server.SetAPIRateLimit(time.Minute, 2)

	for range 2 {
		rec := f.do(t, http.MethodGet, "/api/v1/devices", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (still under the limit): %s", rec.Code, rec.Body)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/devices", token)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
}
