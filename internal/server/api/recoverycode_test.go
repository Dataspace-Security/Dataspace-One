package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/google/uuid"
)

// A SAML-only workspace with an IP allow-list used to have no way back in but
// the platform operator: the recovery code lived with OIDC. Saving SAML now
// mints one, and it gets an owner in from outside the list.
func TestASAMLOnlyWorkspaceHasARecoveryCode(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.owner(t)
	saved := f.configureSAML(t, idp, nil)
	code, _ := saved["recovery_code"].(string)
	if !recoveryCodeShape.MatchString(code) {
		t.Fatalf("SAML save returned recovery code %q", code)
	}
	if f.countAudit(t, "saml.configure") != 1 {
		t.Error("configuring SAML was not audited")
	}
	// Shown once: never readable back.
	if rec := f.do(t, http.MethodGet, "/api/v1/auth/saml/config", "token-a"); strings.Contains(rec.Body.String(), code) {
		t.Error("the recovery code is readable back from the SAML configuration")
	}

	// Lock the workspace to an office range, then come in from elsewhere.
	cookie := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"198.51.100.0/24"}}, from("198.51.100.9")); rec.Code != http.StatusOK {
		t.Fatalf("save allow-list = %d %s", rec.Code, rec.Body)
	}
	outside := "192.0.2.77"
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": owner.Email, "code": code,
	}, from(outside))
	if rec.Code != http.StatusCreated {
		t.Fatalf("recovery on a SAML-only workspace = %d %s", rec.Code, rec.Body)
	}
	var glass *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			glass = c
		}
	}
	if glass == nil {
		t.Fatal("no session cookie")
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/security/identity", glass, nil, from(outside)); rec.Code != http.StatusOK {
		t.Errorf("break-glass session from outside the list = %d %s", rec.Code, rec.Body)
	}
	if detail := f.lastAuditDetail(t, "session.break_glass"); detail["ip_allowlist_bypassed"] != true {
		t.Errorf("audit detail = %v, want ip_allowlist_bypassed", detail)
	}
}

// The code is a workspace sign-in setting: an owner can see that one is
// waiting and mint a new one without touching either SSO configuration.
func TestAnOwnerMintsARecoveryCodeDirectly(t *testing.T) {
	f := newFixture(t)
	owner := f.owner(t)
	ownerCookie := f.sessionFor(t, owner)
	admin := f.signIn(t, "token-a")

	rec := f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", admin, nil, nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["set"] != false {
		t.Fatalf("status before any code = %d %s", rec.Code, rec.Body)
	}

	// Minting voids the code an owner holds, and only an owner can use one,
	// so an admin may not.
	if rec := f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", admin, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin mint = %d, want 403", rec.Code)
	}
	analyst := f.signIn(t, "token-a-analyst")
	if rec := f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", analyst, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst status = %d, want 403", rec.Code)
	}

	rec = f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", ownerCookie, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner mint = %d %s", rec.Code, rec.Body)
	}
	code, _ := decode(t, rec.Body)["recovery_code"].(string)
	if !recoveryCodeShape.MatchString(code) {
		t.Fatalf("minted %q", code)
	}
	if f.countAudit(t, "signin.recovery_code_rotated") != 1 {
		t.Error("minting was not audited")
	}
	rec = f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", admin, nil, nil)
	status := decode(t, rec.Body)
	if status["set"] != true || status["created_at"] == nil || strings.Contains(rec.Body.String(), code) {
		t.Errorf("status after minting = %s", rec.Body)
	}

	// No SSO is configured at all, and the code still works.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": owner.Email, "code": code,
	}, map[string]string{"X-Forwarded-For": "recovery-" + uuid.NewString()})
	if rec.Code != http.StatusCreated {
		t.Fatalf("recovery with a directly minted code = %d %s", rec.Code, rec.Body)
	}
	rec = f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", admin, nil, nil)
	if decode(t, rec.Body)["set"] != false {
		t.Errorf("status after the code was used = %s, want spent", rec.Body)
	}
}

// A code minted by the OIDC save before 0116 keeps working: the OIDC save
// path and the recovery path agree on where the code is.
func TestTheOIDCSaveStillMintsTheWorkspaceCode(t *testing.T) {
	f := newFixture(t)
	f.owner(t)
	f.configureSSO(t)
	rec := f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", f.signIn(t, "token-a"), nil, nil)
	if decode(t, rec.Body)["set"] != true {
		t.Errorf("after an OIDC save: %s", rec.Body)
	}
}
