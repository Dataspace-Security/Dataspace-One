package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// sso_required: when a workspace turns SSO-required on, the emailed
// one-time code stops signing its members in -- the identity provider is
// the only regular way in. The two escapes stay open on purpose: the owner
// recovery code and a break-glass fallback window, because they are the
// ways back in when SSO itself fails.

// ssoRequiredSetting reads the saved sso_required, as an admin.
func ssoRequiredSetting(t *testing.T, f *fixture) bool {
	t.Helper()
	rec := f.idReq(t, http.MethodGet, "/api/v1/security/identity", f.signIn(t, "token-a"), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET identity = %d %s", rec.Code, rec.Body)
	}
	got, _ := decode(t, rec.Body)["sso_required"].(bool)
	return got
}

// TestSSORequiredOffIsUnchanged: a tenant that never set sso_required signs
// in with the email code exactly as before the setting existed.
func TestSSORequiredOffIsUnchanged(t *testing.T) {
	f := newFixture(t)

	if ssoRequiredSetting(t, f) {
		t.Fatal("a tenant that never saved settings has sso_required = true")
	}
	cookie := f.ssoSession(t)
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"sso_required": false}, nil); rec.Code != http.StatusOK {
		t.Fatalf("saving sso_required = false (already off) = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	}); rec.Code != http.StatusOK {
		t.Fatalf("email-code request with sso_required off = %d %s, want 200", rec.Code, rec.Body)
	}
	if f.mailer.count() != 1 {
		t.Fatalf("mailer sent %d, want 1", f.mailer.count())
	}
}

// TestSSORequiredRefusesTheEmailCode: with the setting on, both endpoints
// answer 403 sso_required and no code leaves the building -- even a code
// issued before the setting was turned on. SSO start, the owner recovery
// code and the break-glass fallback window are all unaffected.
func TestSSORequiredRefusesTheEmailCode(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.owner(t)
	saved := f.samlOwnerSave(t, idp, nil)
	recovery, _ := saved["recovery_code"].(string)
	if !recoveryCodeShape.MatchString(recovery) {
		t.Fatalf("the SAML save minted no recovery code: %v", saved)
	}

	// A code issued while the setting is off, verified after it is on.
	if rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example",
	}); rec.Code != http.StatusOK {
		t.Fatalf("request with the setting off = %d %s", rec.Code, rec.Body)
	}
	sent, _ := f.mailer.last()
	pending := extractCode(t, sent.Body)

	// Turning it on is a tightening: it saves without a second factor.
	cookie := f.ssoSession(t)
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"sso_required": true}, nil); rec.Code != http.StatusOK {
		t.Fatalf("turn sso_required on = %d %s, want 200 with no step-up", rec.Code, rec.Body)
	}
	if !ssoRequiredSetting(t, f) {
		t.Fatal("sso_required was not saved")
	}

	admin := map[string]any{"tenant": f.tenantA.Slug, "email": "admin@alpha.example"}
	if rec := f.otpPost(t, "/api/v1/auth/otp/request", admin); rec.Code != http.StatusForbidden ||
		decode(t, rec.Body)["code"] != "sso_required" {
		t.Errorf("request with the setting on = %d %s, want 403 sso_required", rec.Code, rec.Body)
	}
	if rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": pending,
	}); rec.Code != http.StatusForbidden || decode(t, rec.Body)["code"] != "sso_required" {
		t.Errorf("verify of a code issued before the setting = %d %s, want 403 sso_required", rec.Code, rec.Body)
	}
	if n := f.mailer.count(); n != 1 {
		t.Errorf("mailer sent %d, want only the code issued before the setting", n)
	}

	// SSO still works: the setting closes the email path, not the IdP. The
	// helper completes the exchange; success lands on the redirect.
	if rec := f.samlSignIn(t, idp, owner.Email); rec.Code != http.StatusFound ||
		rec.Header().Get("Location") != "/incidents" {
		t.Errorf("SAML sign-in with sso_required on = %d %s, want 302 /incidents", rec.Code, rec.Header().Get("Location"))
	}

	// The owner recovery code is one of the two escapes: it signs the owner
	// in with the email code refused.
	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": owner.Email, "code": recovery,
	}, from("198.51.100.77")); rec.Code != http.StatusCreated {
		t.Errorf("recovery-code sign-in with sso_required on = %d %s, want 201", rec.Code, rec.Body)
	}

	// The break-glass fallback window is the other escape: while it is open
	// the email code works for the whole tenant, member included; when it
	// closes, the refusal comes back.
	until := time.Now().Add(time.Hour)
	if err := f.env.DB.SetOTPFallback(context.Background(), f.tenantA.ID, &until); err != nil {
		t.Fatal(err)
	}
	if rec := f.otpPost(t, "/api/v1/auth/otp/request", admin); rec.Code != http.StatusOK {
		t.Errorf("request with the fallback window open = %d %s, want 200", rec.Code, rec.Body)
	}
	if f.mailer.count() != 2 {
		t.Errorf("mailer sent %d, want 2", f.mailer.count())
	}
	if err := f.env.DB.SetOTPFallback(context.Background(), f.tenantA.ID, nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.otpPost(t, "/api/v1/auth/otp/request", admin); rec.Code != http.StatusForbidden ||
		decode(t, rec.Body)["code"] != "sso_required" {
		t.Errorf("request after the window closed = %d %s, want 403 sso_required", rec.Code, rec.Body)
	}
}

// TestTurningOffSSORequiredOwesStepUp: sso_required on is a tightening
// (nothing asked); off reopens the email path that bypasses the identity
// provider and its MFA, so it is a weakening of sign-in and owes the same
// step-up the other weakening saves do (identity.settings_weaken).
// TestSSORequiredNeedsAConfiguredIdP: with no identity provider at all, the
// switch cannot be turned on -- it would refuse the email code and leave
// nothing else to sign in with. The owner recovery code and the break-glass
// window are back doors, not sign-in paths; a mis-configuration must stay
// reversible, so turning it off is never refused.
func TestSSORequiredNeedsAConfiguredIdP(t *testing.T) {
	f := newFixture(t)
	cookie := f.ssoSession(t)

	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"sso_required": true}, nil); rec.Code != http.StatusBadRequest ||
		errorCode(t, rec) != "sso_required_no_idp" {
		t.Fatalf("turning sso_required on with no IdP = %d %s, want 400 sso_required_no_idp", rec.Code, rec.Body)
	}
	if ssoRequiredSetting(t, f) {
		t.Error("the setting was saved although no identity provider is configured")
	}
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"sso_required": false}, nil); rec.Code != http.StatusOK {
		t.Errorf("turning it off = %d %s, want 200", rec.Code, rec.Body)
	}

	// With an IdP on the workspace the same save goes through: the refusal
	// is about the missing provider, not the switch.
	f2, idp := samlFixture(t)
	f2.samlOwnerSave(t, idp, nil)
	if rec := f2.idReq(t, http.MethodPut, "/api/v1/security/identity", f2.ssoSession(t),
		map[string]any{"sso_required": true}, nil); rec.Code != http.StatusOK {
		t.Errorf("with SAML configured, turning it on = %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestTurningOffSSORequiredOwesStepUp(t *testing.T) {
	// The IdP is configured: turning the switch on now requires it
	// (sso_required_no_idp), and it is the state this test's weakening
	// (turning it off) is meaningful in.
	f, idp := samlFixture(t)
	f.samlOwnerSave(t, idp, nil)
	cookie := f.ssoSession(t)
	office := from("198.51.100.9")
	put := func(body map[string]any, hdr map[string]string) *httptest.ResponseRecorder {
		return f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie, body, both(office, hdr))
	}

	// On: tightening, saves even with no factor proven at all -- and the
	// IdP is configured, so the sso_required_no_idp guard is not the thing
	// being exercised here.
	if rec := put(map[string]any{"sso_required": true}, nil); rec.Code != http.StatusOK {
		t.Fatalf("turning sso_required on = %d %s, want 200 with no step-up", rec.Code, rec.Body)
	}

	// Age the proof past the step-up window.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update sessions set mfa_at = now() - interval '6 minutes' where token_hash = $1`,
		store.HashSessionToken(cookie.Value)); err != nil {
		t.Fatal(err)
	}

	// Off with a stale factor: refused, nothing saved.
	rec := put(map[string]any{"sso_required": false}, reason(goodReason))
	got := decode(t, rec.Body)
	if rec.Code != http.StatusForbidden || got["code"] != "step_up_required" ||
		got["action"] != "identity.settings_weaken" {
		t.Errorf("turning sso_required off with a stale factor = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	if !ssoRequiredSetting(t, f) {
		t.Error("the refused save turned sso_required off anyway")
	}

	// Prove the factor: fresh save without a reason is refused; with the
	// reason it saves, and the audit carries it.
	f.proveFactorOn(t, cookie)
	if rec := put(map[string]any{"sso_required": false}, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("off with a fresh factor and no reason = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	if rec := put(map[string]any{"sso_required": false}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("turn sso_required off with step-up = %d %s", rec.Code, rec.Body)
	}
	if ssoRequiredSetting(t, f) {
		t.Error("the step-up save did not turn sso_required off")
	}
	details := f.auditDetails(t, "identity.settings")
	if n := len(details); n < 2 {
		t.Fatalf("identity.settings rows = %d, want the on and the off saves", n)
	}
	last := details[len(details)-1]
	if !strings.Contains(last, goodReason) || !strings.Contains(last, `"step_up"`) {
		t.Errorf("the off save's audit = %s, want the reason and the step-up", last)
	}
}
