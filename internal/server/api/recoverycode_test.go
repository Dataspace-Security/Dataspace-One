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
// mints one, and it gets an owner in from outside the list. And the code is
// the owner's: only an owner who proved the step-up gets it back, and the
// admin's save of the same configuration is refused outright.
func TestASAMLOnlyWorkspaceHasARecoveryCode(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.owner(t)
	saved := f.samlOwnerSave(t, idp, nil)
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

	// The same save by the admin is refused (the save is owner-only), so it
	// neither returns nor clobbers the owner's code.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/auth/saml/config", "token-a",
		map[string]any{"metadata_xml": idp.metadata()}); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "recovery_code") {
		t.Errorf("the admin's SAML save = %d %s, want 403 and no recovery code", rec.Code, rec.Body)
	}

	// Lock the workspace to an office range, then come in from elsewhere. The
	// code still works after the admin's attempt: it is the owner's and
	// theirs alone.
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

	// Minting is a step-up act: the owner without a fresh second factor and
	// a reason is asked for them, and nothing is minted.
	rec = f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", ownerCookie, nil, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("owner mint without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	if f.countAudit(t, "signin.recovery_code_rotated") != 0 {
		t.Fatal("a refused mint was recorded as a rotation")
	}

	f.enrolTOTP(t, ownerCookie)
	rec = f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", ownerCookie, nil, reason(goodReason))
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
// path and the recovery path agree on where the code is. Only the owner's
// step-up-proven save mints it -- an admin's save of the same configuration
// is refused, and leaves a workspace with no code at all.
func TestTheOIDCSaveStillMintsTheWorkspaceCode(t *testing.T) {
	f := newFixture(t)
	f.configureSSO(t)
	rec := f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", f.signIn(t, "token-a"), nil, nil)
	if decode(t, rec.Body)["set"] != true {
		t.Errorf("after an OIDC save: %s", rec.Body)
	}

	// The admin's save of the same configuration is refused: the status
	// endpoint still reports the owner's code, and an admin save never
	// creates one where there was none.
	if rec := f.ssoAdminSave(t); rec.Code != http.StatusForbidden {
		t.Errorf("admin save = %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", f.signIn(t, "token-a"), nil, nil);
		decode(t, rec.Body)["set"] != true {
		t.Errorf("after an admin save: %s, want the owner's code kept", rec.Body)
	}
	f2 := newFixture(t)
	f2.addOwner(t)
	adminOnly := f2.ssoAdminSave(t)
	if adminOnly.Code != http.StatusForbidden || strings.Contains(adminOnly.Body.String(), "recovery_code") {
		t.Fatalf("admin save on a fresh workspace = %d %s, want 403 and no recovery code", adminOnly.Code, adminOnly.Body)
	}
	if rec := f2.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", f2.signIn(t, "token-a"), nil, nil);
		decode(t, rec.Body)["set"] != false {
		t.Errorf("after an admin-only save: %s, want no code set", rec.Body)
	}
}

// The break-glass session is the owner back in after spending the code, and
// minting the next one is part of getting out of that state: it is not asked
// for the step-up reason a signed-in owner is, the same exemption the SSO
// saves give it.
func TestABreakGlassSessionMintsTheNextRecoveryCode(t *testing.T) {
	f := newFixture(t)
	owner := f.addOwner(t)
	stepped := f.ssoSession(t)
	rec := f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", stepped, nil, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("owner mint with step-up = %d %s", rec.Code, rec.Body)
	}
	code, _ := decode(t, rec.Body)["recovery_code"].(string)

	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": owner.Email, "code": code,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("recovery = %d %s", rec.Code, rec.Body)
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
	f.proveFactorOn(t, glass)

	rec = f.idReq(t, http.MethodPost, "/api/v1/security/recovery-code", glass, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("break-glass mint without a reason = %d %s, want 200", rec.Code, rec.Body)
	}
	if next, _ := decode(t, rec.Body)["recovery_code"].(string); !recoveryCodeShape.MatchString(next) || next == code {
		t.Errorf("break-glass minted %q", next)
	}
}
