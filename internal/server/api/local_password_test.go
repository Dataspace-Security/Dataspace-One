package api_test

import (
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
)

// POST /me/password: a user with no local password (an SSO user adding one)
// has no current password to prove, so the console session must prove a
// fresh second factor; a token cannot do it at all. Once a password exists,
// the current-password check is metered so the session cannot be used as a
// guess oracle.
func TestChangeMyPasswordNeedsStepUpAndHasAGuessBudget(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.SingleTenant = true })
	u := f.owner(t)
	cookie := f.sessionFor(t, u)
	const first, second = "correct horse battery", "another long password"

	rec := f.idReq(t, http.MethodPost, "/api/v1/me/password", cookie,
		map[string]string{"new_password": first}, reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("set a first password without a fresh factor = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/me/password", "token-a",
		map[string]string{"new_password": first}); rec.Code != http.StatusForbidden {
		t.Fatalf("a token set the admin's first password = %d %s, want 403", rec.Code, rec.Body)
	}

	f.enrolTOTP(t, cookie)
	rec = f.idReq(t, http.MethodPost, "/api/v1/me/password", cookie,
		map[string]string{"new_password": first}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("set a first password with step-up = %d %s", rec.Code, rec.Body)
	}

	// The budget is 10 calls per user per 15 minutes; the two calls above
	// spent two of them.
	for i := 0; i < 8; i++ {
		rec = f.idReq(t, http.MethodPost, "/api/v1/me/password", cookie,
			map[string]string{"current_password": "wrong guess number", "new_password": second}, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong guess %d = %d %s, want 401", i+1, rec.Code, rec.Body)
		}
	}
	rec = f.idReq(t, http.MethodPost, "/api/v1/me/password", cookie,
		map[string]string{"current_password": first, "new_password": second}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("guess past the budget = %d %s, want 429", rec.Code, rec.Body)
	}
}
