package api_test

import (
	"net/http"
	"testing"
)

// Govern/Admin live test N2: an OIDC configuration could not be removed.
// It now can, the way SAML's is: owner-only, behind the sign-in save's
// step-up, audited, and never held by the Owner/Admin gate.
func TestTheOwnerCanRemoveTheOIDCConfiguration(t *testing.T) {
	f := newFixture(t)
	f.configureSSO(t)
	issuer := func() any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/auth/oidc/config", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("read config = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["issuer"]
	}
	if issuer() != "https://idp.example" {
		t.Fatalf("not configured before the test")
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/auth/oidc/config", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin remove = %d, want 403", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "oidc.remove")); n != 0 {
		t.Errorf("a refused remove wrote %d oidc.remove rows", n)
	}
	// Without a reason the step-up refuses.
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/auth/oidc/config", f.ssoSession(t), nil, nil); rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Errorf("owner remove without a reason = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	rec := f.idReq(t, http.MethodDelete, "/api/v1/auth/oidc/config", f.ssoSession(t), nil, reason(goodReason))
	if rec.Code != http.StatusOK || decode(t, rec.Body)["removed"] != true {
		t.Fatalf("owner remove = %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "oidc.remove")); n != 1 {
		t.Errorf("oidc.remove rows = %d, want 1", n)
	}
	if got := issuer(); got != nil && got != "" {
		t.Errorf("still configured after removal: issuer %v", got)
	}
}
