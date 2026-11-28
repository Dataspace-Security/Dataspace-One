package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/totp"
	"github.com/google/uuid"
)

// accountJSON is postJSON for any method, with extra headers -- the platform
// token, a session cookie's Sec-Fetch-Site, or a fresh X-Forwarded-For for
// an endpoint rate-limited per source (see signIn's own comment on why that
// must be random).
func (f *fixture) accountJSON(t *testing.T, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// uncachedFixture is newFixture with the account-state cache off, so a
// change made through the store is seen by the very next request.
func uncachedFixture(t *testing.T, customize func(*api.Options)) *fixture {
	t.Helper()
	f := newFixtureWithOptions(t, customize)
	f.server.SetAccountStateCacheTTL(-1)
	return f
}

// addOwner returns the tenant-A owner, creating it on first call. A test may
// call it (for the break-glass assertions) and then let configureSSO call it
// again; the second call is a no-op, so the two always agree on who the
// owner is.
func (f *fixture) addOwner(t *testing.T) store.User {
	t.Helper()
	if owner, err := f.env.DB.UserByEmail(context.Background(), f.tenantA.ID, "owner@alpha.example"); err == nil {
		return owner
	}
	owner, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	return owner
}

func TestAccountStateIsReadableByEveryRole(t *testing.T) {
	f := newFixture(t)

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/account", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body %s)", token, rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		if body["mode"] != "trial" {
			t.Errorf("%s: mode = %v, want trial for a tenant with no trial clock", token, body["mode"])
		}
		if body["write_allowed"] != true || body["enroll_allowed"] != true {
			t.Errorf("%s: an open-ended trial must allow writes: %v", token, body)
		}
		if body["banner"] != nil {
			t.Errorf("%s: banner = %v, want none", token, body["banner"])
		}
		if body["slug"] != f.tenantA.Slug {
			t.Errorf("%s: slug = %v, want %s", token, body["slug"], f.tenantA.Slug)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/account", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d, want 401", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/session", "token-a")
	state, _ := decode(t, rec.Body)["account_state"].(map[string]any)
	if state["mode"] != "trial" {
		t.Errorf("GET /api/v1/session account_state = %v, want the trial state", state)
	}
}

func TestEndedTrialMakesTheConsoleReadOnly(t *testing.T) {
	f := uncachedFixture(t, nil)
	ctx := context.Background()
	ended := time.Now().Add(-time.Hour)
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", &ended); err != nil {
		t.Fatal(err)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	body := decode(t, rec.Body)
	if body["mode"] != "trial_ended" || body["write_allowed"] != false {
		t.Fatalf("account = %v, want trial_ended and read-only", body)
	}
	banner, _ := body["banner"].(map[string]any)
	if banner["tone"] != "crit" || banner["action"] != "Choose a plan" {
		t.Errorf("banner = %v", banner)
	}

	// Reads work for everyone.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/devices", token); rec.Code != http.StatusOK {
			t.Errorf("%s GET /devices = %d, want 200", token, rec.Code)
		}
	}

	// Writes are locked, not forbidden: the caller may do this, the account
	// may not.
	rec = f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{"label": "x", "expires_in_days": 7})
	if rec.Code != http.StatusLocked {
		t.Fatalf("POST /enrollment-tokens = %d, want 423 (body %s)", rec.Code, rec.Body)
	}
	locked := decode(t, rec.Body)
	if locked["state"] != "trial_ended" || !strings.Contains(locked["error"].(string), "Enrollment is paused") {
		t.Errorf("423 body = %v", locked)
	}
	rec = f.accountJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"events_days": 30}, nil)
	if rec.Code != http.StatusLocked {
		t.Errorf("PUT /retention = %d, want 423", rec.Code)
	}
	if decode(t, rec.Body)["state"] != "trial_ended" {
		t.Error("423 body does not name the state")
	}

	// The exits stay open: sign-out, billing, exports.
	cookie := f.signIn(t, "token-a")
	if rec := f.withCookie(t, http.MethodDelete, "/api/v1/session", cookie, "same-origin"); rec.Code != http.StatusOK {
		t.Errorf("sign-out while read-only = %d, want 200", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"subject": "someone@alpha.example"})
	if rec.Code == http.StatusLocked {
		t.Error("an export was refused by the read-only gate")
	}

	// Tenant B is untouched.
	rec = f.postJSON(t, "/api/v1/enrollment-tokens", "token-b", map[string]any{"label": "b", "expires_in_days": 7})
	if rec.Code != http.StatusCreated {
		t.Errorf("tenant B write = %d, want 201", rec.Code)
	}

	// Choosing a plan lifts it.
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "team", nil); err != nil {
		t.Fatal(err)
	}
	rec = f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{"label": "x", "expires_in_days": 7})
	if rec.Code != http.StatusCreated {
		t.Errorf("after choosing a plan: %d, want 201", rec.Code)
	}
	if mode := decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a").Body)["mode"]; mode != "active" {
		t.Errorf("mode = %v, want active", mode)
	}
}

func TestDunningBannerAudienceAndReadOnlyDay(t *testing.T) {
	f := uncachedFixture(t, nil)
	ctx := context.Background()
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "team", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.MarkPaymentFailed(ctx, f.tenantA.Slug, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Day 0: owners only. The admin fixture user does not see it, and
	// neither does the analyst; both can still write.
	for _, token := range []string{"token-a", "token-a-analyst"} {
		body := decode(t, f.do(t, http.MethodGet, "/api/v1/account", token).Body)
		if body["mode"] != "dunning" || body["banner"] != nil || body["write_allowed"] != true {
			t.Errorf("%s day 0: %v", token, body)
		}
	}

	// Day 14: read-only for everyone, banner for everyone.
	if _, err := f.env.DB.MarkPaymentRecovered(ctx, f.tenantA.Slug); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.MarkPaymentFailed(ctx, f.tenantA.Slug, time.Now().Add(-15*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a-analyst").Body)
	if body["mode"] != "read_only" || body["banner"] == nil || body["write_allowed"] != false {
		t.Errorf("analyst day 14: %v", body)
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{"name": "x"})
	if rec.Code != http.StatusLocked {
		t.Errorf("POST /policies on day 14 = %d, want 423", rec.Code)
	}
	if decode(t, rec.Body)["state"] != "read_only" {
		t.Error("423 does not say read_only")
	}
}

func TestSuspendedWorkspaceIsOwnersOnly(t *testing.T) {
	f := uncachedFixture(t, nil)
	ctx := context.Background()
	owner := f.addOwner(t)
	adminCookie := f.signIn(t, "token-a")
	if _, err := f.env.DB.SuspendTenant(ctx, f.tenantA.Slug, "terms", time.Now()); err != nil {
		t.Fatal(err)
	}

	// An existing non-owner credential is refused on its next request...
	rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin in a suspended workspace = %d, want 403 (body %s)", rec.Code, rec.Body)
	}
	if msg := decode(t, rec.Body)["error"]; !strings.Contains(msg.(string), "Only owners can sign in") {
		t.Errorf("error = %v", msg)
	}
	// ...but keeps the door out: reading why, reading their own session,
	// leaving for another workspace, and signing out all still work.
	rec = f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["mode"] != "suspended" {
		t.Errorf("admin GET /account while suspended = %d %s, want 200 and mode suspended", rec.Code, rec.Body)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", adminCookie, ""); rec.Code != http.StatusOK {
		t.Errorf("admin GET /session while suspended = %d, want 200", rec.Code)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", "", nil,
		map[string]string{"Cookie": adminCookie.String(), "Sec-Fetch-Site": "same-origin"})
	if msg, _ := decode(t, rec.Body)["error"].(string); strings.Contains(msg, "Only owners can sign in") {
		t.Errorf("the workspace switch was refused by the suspension gate: %d %s", rec.Code, rec.Body)
	}
	if rec := f.withCookie(t, http.MethodDelete, "/api/v1/session", adminCookie, "same-origin"); rec.Code != http.StatusOK {
		t.Errorf("admin sign-out while suspended = %d, want 200 (body %s)", rec.Code, rec.Body)
	}

	// A non-owner cannot sign in with the development token...
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/session", "", map[string]string{"token": "token-a"},
		map[string]string{"Sec-Fetch-Site": "same-origin"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("dev-token sign-in for an admin = %d, want 403", rec.Code)
	}
	// ...nor with an email code, even a correct one.
	admin, err := f.env.DB.FindUser(ctx, f.tenantA.Slug, "admin@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.CreateOTP(ctx, f.tenantA.ID, admin.ID, sha256Of("123456"), time.Now()); err != nil {
		t.Fatal(err)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/otp/verify", "",
		map[string]string{"tenant": f.tenantA.Slug, "email": admin.Email, "code": "123456"}, nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("OTP sign-in for an admin = %d, want 403 (body %s)", rec.Code, rec.Body)
	}

	// Owners sign in, read, and export.
	if err := f.env.DB.CreateOTP(ctx, f.tenantA.ID, owner.ID, sha256Of("654321"), time.Now()); err != nil {
		t.Fatal(err)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/otp/verify", "",
		map[string]string{"tenant": f.tenantA.Slug, "email": owner.Email, "code": "654321"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner OTP sign-in = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			cookie = c
		}
	}
	rec = f.withCookie(t, http.MethodGet, "/api/v1/account", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("owner GET /account = %d", rec.Code)
	}
	body := decode(t, rec.Body)
	if body["mode"] != "suspended" || body["suspended_reason"] != "terms" {
		t.Errorf("owner sees %v", body)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/audit", cookie, ""); rec.Code != http.StatusOK {
		t.Errorf("owner reading the audit log while suspended = %d, want 200", rec.Code)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/policies", "", map[string]any{"name": "x"},
		map[string]string{"Cookie": cookie.String(), "Sec-Fetch-Site": "same-origin"})
	if rec.Code != http.StatusLocked {
		t.Errorf("owner writing while suspended = %d, want 423", rec.Code)
	}

	// Tenant B is unaffected.
	if rec := f.do(t, http.MethodGet, "/api/v1/account", "token-b"); rec.Code != http.StatusOK {
		t.Errorf("tenant B = %d, want 200", rec.Code)
	}
}

func TestPlatformOperationsNeedTheToken(t *testing.T) {
	const secret = "platform-secret-for-tests"
	f := uncachedFixture(t, func(o *api.Options) { o.PlatformAdminToken = secret })
	suspend := map[string]string{"tenant": f.tenantA.Slug, "reason": "legal_hold"}

	rec := f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "", suspend, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", rec.Code)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "", suspend,
		map[string]string{"X-Platform-Token": "wrong"})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", rec.Code)
	}
	// A tenant admin's own credential is not a platform credential.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "token-a", suspend, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant admin = %d, want 401", rec.Code)
	}
	if f.countAudit(t, "account.suspend") != 0 {
		t.Error("a refused suspension was audited")
	}

	with := map[string]string{"X-Platform-Token": secret}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "", suspend, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend = %d (body %s)", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["mode"] != "suspended" || body["suspended_reason"] != "legal_hold" {
		t.Errorf("suspend response = %v", body)
	}
	if f.countAudit(t, "account.suspend") != 1 {
		t.Error("suspension not audited")
	}
	if detail := f.lastAuditDetail(t, "account.suspend"); detail["reason"] != "legal_hold" {
		t.Errorf("audit detail = %v", detail)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin after platform suspend = %d, want 403", rec.Code)
	}

	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "",
		map[string]string{"tenant": f.tenantA.Slug, "reason": "because"}, with)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("free-text reason = %d, want 400", rec.Code)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "",
		map[string]string{"tenant": "no-such-tenant", "reason": "terms"}, with)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown tenant = %d, want 404", rec.Code)
	}

	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/unsuspend", "", map[string]string{"tenant": f.tenantA.Slug}, with)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["mode"] != "trial" {
		t.Errorf("unsuspend = %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "account.unsuspend") != 1 {
		t.Error("unsuspension not audited")
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("admin after unsuspend = %d, want 200", rec.Code)
	}

	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/payment-failed", "", map[string]string{"tenant": f.tenantA.Slug}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("payment-failed = %d", rec.Code)
	}
	if body := decode(t, rec.Body); body["mode"] != "dunning" || body["dunning_step"] != float64(1) {
		t.Errorf("after payment failure: %v", body)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/account/payment-recovered", "", map[string]string{"tenant": f.tenantA.Slug}, with)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["mode"] != "trial" {
		t.Errorf("payment-recovered = %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "account.payment_failed") != 1 || f.countAudit(t, "account.payment_recovered") != 1 {
		t.Error("payment operations not audited")
	}
}

func TestPlatformOperationsAreUnconfiguredWithoutAToken(t *testing.T) {
	f := newFixture(t)
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/account/suspend", "",
		map[string]string{"tenant": f.tenantA.Slug, "reason": "terms"},
		map[string]string{"X-Platform-Token": "anything"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 on a deployment with no platform token", rec.Code)
	}
}

var recoveryCodeShape = regexp.MustCompile(`^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$`)

// ssoBody is the fixed sign-in configuration the SSO save tests exchange; a
// different issuer per fixture is not what they are asserting about.
func ssoBody() map[string]any {
	return map[string]any{
		"issuer": "https://idp.example", "client_id": "console", "client_secret": "s3cret",
		"allowed_domains": []string{}, "provision_users": false, "default_role": "analyst",
	}
}

// ssoSession returns the tenant-A owner's step-up-proven console session,
// enrolling the owner's TOTP on first use and caching it so a test that
// saves SSO more than once proves the factor only once (a confirmed TOTP
// enrolment cannot be re-enrolled). The owner's mfa_at stays fresh across the
// test's short lifetime, so the cached session keeps passing step-up.
func (f *fixture) ssoSession(t *testing.T) *http.Cookie {
	t.Helper()
	if f.ssoStepUpSession != nil {
		return f.ssoStepUpSession
	}
	owner := f.addOwner(t)
	cookie := f.sessionFor(t, owner)
	f.enrolTOTP(t, cookie)
	f.ssoStepUpSession = cookie
	return cookie
}

// proveFactorOn proves the owner's confirmed TOTP on a session that does not
// yet carry it -- the break-glass session, which is the owner's only way back
// in when SSO is broken and so is held to the workspace's MFA requirement.
// Each call spends a fresh time step (a code works once), advancing the
// fixture's cached step so a later prove on yet another session is fresh too.
func (f *fixture) proveFactorOn(t *testing.T, cookie *http.Cookie) {
	t.Helper()
	f.ssoSession(t)
	f.ssoTotpStep++
	rec := f.idReq(t, http.MethodPost, "/api/v1/me/mfa/verify", cookie,
		map[string]string{"code": totp.HOTP(f.ssoTotpSecret, uint64(f.ssoTotpStep), totp.Digits)}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("prove factor on session = %d %s", rec.Code, rec.Body)
	}
}

// configureSSO saves the sign-in configuration the way the owner can: with a
// fresh second factor and a typed reason. The save is what mints the
// break-glass code, and the code is the owner's, so it is the owner who gets
// it back.
func (f *fixture) configureSSO(t *testing.T) string {
	t.Helper()
	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", f.ssoSession(t), ssoBody(), reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("configure SSO: %d %s", rec.Code, rec.Body)
	}
	code, _ := decode(t, rec.Body)["recovery_code"].(string)
	if !recoveryCodeShape.MatchString(code) {
		t.Fatalf("recovery code %q is not XXXX-XXXX-XXXX from the unambiguous alphabet", code)
	}
	return code
}

// ssoAdminSave attempts the same save with the admin bearer: refused outright
// (403) now that the save is owner-only -- an admin who could point SSO at an
// IdP they control and assert the owner's email would mint an owner session.
func (f *fixture) ssoAdminSave(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	return f.accountJSON(t, http.MethodPut, "/api/v1/auth/oidc/config", "token-a", ssoBody(), nil)
}

func TestSSOSaveMintsARecoveryCodeShownOnce(t *testing.T) {
	f := newFixture(t)
	code := f.configureSSO(t)

	// The same save by the admin is refused outright: it is owner-only, the
	// escalation hole this test exists to close.
	admin := f.ssoAdminSave(t)
	if admin.Code != http.StatusForbidden {
		t.Fatalf("admin save = %d %s, want 403 (owner-only)", admin.Code, admin.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/auth/oidc/config", "token-a")
	if strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Body.String(), "recovery") {
		t.Error("the recovery code is readable back from the configuration")
	}
	// Only the owner's save is audited; the refused admin save is not.
	if f.countAudit(t, "oidc.configure") != 1 {
		t.Error("configuring SSO was not audited exactly once")
	}
	// Saving again (as the owner) rotates it.
	if again := f.configureSSO(t); again == code {
		t.Error("a second save returned the same recovery code")
	}
}

// A refused step-up must stop the save, not annotate it: no configuration
// written, no audit row, no recovery code, the response is the step-up
// refusal itself. This is the fail-open the old order had -- PutOIDCConfig
// ran first, then a failed step-up was only recorded and the handler kept
// going to a second write.
func TestSSOSaveStopsWhenTheStepUpIsRefused(t *testing.T) {
	f := newFixture(t)
	owner := f.addOwner(t)
	// A bare session: no second factor, no fresh step-up.
	cookie := f.sessionFor(t, owner)

	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", cookie, ssoBody(), reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("owner save without step-up = %d %s, want the step-up refusal", rec.Code, rec.Body)
	}

	// Nothing was written, and the save left no audit trail.
	if _, err := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); !errors.Is(err, store.ErrNoOIDCConfig) {
		t.Errorf("a refused save wrote the configuration: %v", err)
	}
	if n := f.countAudit(t, "oidc.configure"); n != 0 {
		t.Errorf("a refused save was audited %d times", n)
	}
	// A recovery code was not minted or handed over by the refused save.
	if strings.Contains(rec.Body.String(), "recovery_code") {
		t.Error("the refusal response carries a recovery code")
	}
	oneJSONResponse(t, rec)

	// Now over an existing configuration, with the email-code fallback open
	// and the recovery code spent: a save refused at the step-up (a fresh
	// factor, but no reason) must leave all three exactly as they were.
	code := f.configureSSO(t)
	glass := f.breakGlass(t, owner, code)
	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/oidc/fallback", "", nil,
		map[string]string{"Cookie": glass.String(), "Sec-Fetch-Site": "same-origin"}); rec.Code != http.StatusOK {
		t.Fatalf("open the fallback = %d %s", rec.Code, rec.Body)
	}
	configures, stepUps := f.countAudit(t, "oidc.configure"), f.countAudit(t, "stepup.authorise")

	// The owner's own step-up-proven session (fresh factor), minus the reason.
	fresh := f.ssoSession(t)
	swapped := ssoBody()
	swapped["issuer"] = "https://other-idp.example"
	rec = f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", fresh, swapped, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("owner save with no reason = %d %s, want the step-up refusal", rec.Code, rec.Body)
	}
	oneJSONResponse(t, rec)
	if cfg, err := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); err != nil || cfg.Issuer != "https://idp.example" {
		t.Errorf("after a refused save the issuer is %q (%v), want the saved one kept", cfg.Issuer, err)
	}
	if got := f.countAudit(t, "oidc.configure"); got != configures {
		t.Errorf("a refused save added %d oidc.configure rows", got-configures)
	}
	if got := f.countAudit(t, "stepup.authorise"); got != stepUps {
		t.Errorf("a refused save added %d stepup.authorise rows", got-stepUps)
	}
	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "").Body)
	if methods["otp_fallback_until"] == nil {
		t.Error("a refused save closed the email-code fallback")
	}
	status := decode(t, f.idReq(t, http.MethodGet, "/api/v1/security/recovery-code", f.signIn(t, "token-a"), nil, nil).Body)
	if status["set"] != false {
		t.Errorf("a refused save minted a recovery code: %v", status)
	}
}

// oneJSONResponse fails unless the body is exactly one JSON value: a handler
// that wrote its refusal and then carried on would append a second.
func oneJSONResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	var first, second any
	if err := dec.Decode(&first); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body)
	}
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		t.Errorf("response carries more than one JSON value: %s", rec.Body)
	}
}

// breakGlass redeems the owner's recovery code and returns the break-glass
// session, with the owner's factor proven on it (an owner with a confirmed
// factor is held to the MFA requirement on every session).
func (f *fixture) breakGlass(t *testing.T, owner store.User, code string) *http.Cookie {
	t.Helper()
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": owner.Email, "code": code,
	}, map[string]string{"X-Forwarded-For": "recovery-" + uuid.NewString()})
	if rec.Code != http.StatusCreated {
		t.Fatalf("recovery = %d %s", rec.Code, rec.Body)
	}
	glass := sessionCookieOf(rec)
	if glass == nil {
		t.Fatal("no break-glass session cookie")
	}
	f.proveFactorOn(t, glass)
	return glass
}

// The break-glass session is the owner's way back in when SSO is what broke,
// so it saves the fixed configuration (OIDC or SAML) without the step-up's
// reason -- the same request from an ordinary owner session is refused.
func TestABreakGlassSessionSavesTheSSOFixWithoutAStepUp(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.addOwner(t)
	code := f.configureSSO(t)
	glass := f.breakGlass(t, owner, code)

	// The owner's ordinary session, factor fresh, with no reason: refused.
	ordinary := f.ssoSession(t)
	if rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", ordinary, ssoBody(), nil); errorCode(t, rec) != "step_up_required" {
		t.Fatalf("ordinary owner session, no reason = %d %s, want the step-up refusal", rec.Code, rec.Body)
	}

	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", glass, ssoBody(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("break-glass OIDC save = %d %s, want 200", rec.Code, rec.Body)
	}
	oneJSONResponse(t, rec)
	if next, _ := decode(t, rec.Body)["recovery_code"].(string); !recoveryCodeShape.MatchString(next) || next == code {
		t.Errorf("break-glass OIDC save returned recovery code %q, want a fresh one", next)
	}
	if n := f.countAudit(t, "oidc.configure"); n != 2 {
		t.Errorf("oidc.configure rows = %d, want 2 (the owner's save and the break-glass one)", n)
	}

	rec = f.idReq(t, http.MethodPut, "/api/v1/auth/saml/config", glass,
		map[string]any{"metadata_xml": idp.metadata(), "email_attribute": "mail"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("break-glass SAML save = %d %s, want 200", rec.Code, rec.Body)
	}
	if next, _ := decode(t, rec.Body)["recovery_code"].(string); !recoveryCodeShape.MatchString(next) {
		t.Errorf("break-glass SAML save returned recovery code %q", next)
	}
	if n := f.countAudit(t, "saml.configure"); n != 1 {
		t.Errorf("saml.configure rows = %d, want 1", n)
	}
}

func TestBreakGlassRecovery(t *testing.T) {
	f := newFixture(t)
	owner := f.addOwner(t)
	code := f.configureSSO(t)
	ip := map[string]string{"X-Forwarded-For": "recovery-" + uuid.NewString()}

	// Case, spacing and dashes are forgiven; the characters are not.
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": "Owner@Alpha.example",
		"code": strings.ToLower(strings.ReplaceAll(code, "-", " ")),
	}, ip)
	if rec.Code != http.StatusCreated {
		t.Fatalf("recovery = %d (body %s)", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["break_glass"] != true || body["role"] != "owner" || body["email"] != owner.Email {
		t.Errorf("recovery session = %v", body)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie issued")
	}
	if until := time.Until(cookie.Expires); until > 61*time.Minute || until < 55*time.Minute {
		t.Errorf("break-glass cookie lasts %s, want about an hour", until)
	}
	if f.countAudit(t, "session.break_glass") != 1 {
		t.Error("break-glass sign-in not audited")
	}

	rec = f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, "")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["break_glass"] != true {
		t.Errorf("GET /session on a break-glass cookie = %d %s", rec.Code, rec.Body)
	}

	// The fallback: break-glass sessions only. The owner enrolled TOTP to save
	// the SSO, so the owner has a confirmed factor and the break-glass session
	// is held to the workspace's MFA requirement: it owes a fresh second
	// factor before it may reach the (non-MFA-exempt) fallback endpoint.
	f.proveFactorOn(t, cookie)

	ordinary := f.signIn(t, "token-a")
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/oidc/fallback", "", nil,
		map[string]string{"Cookie": ordinary.String(), "Sec-Fetch-Site": "same-origin"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("fallback from an ordinary admin session = %d, want 403", rec.Code)
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/oidc/fallback", "", nil,
		map[string]string{"Cookie": cookie.String(), "Sec-Fetch-Site": "same-origin"})
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback from the break-glass session = %d (body %s)", rec.Code, rec.Body)
	}
	if f.countAudit(t, "auth.otp_fallback") != 1 {
		t.Error("opening the fallback was not audited")
	}
	rec = f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "")
	if decode(t, rec.Body)["otp_fallback_until"] == nil {
		t.Error("auth methods do not announce the email-code fallback")
	}

	// Fixing SSO closes the fallback.
	f.configureSSO(t)
	rec = f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "")
	if decode(t, rec.Body)["otp_fallback_until"] != nil {
		t.Error("saving a fixed SSO configuration left the fallback open")
	}
}

func TestBreakGlassRefusalsAndLockout(t *testing.T) {
	f := newFixture(t)
	f.addOwner(t)
	code := f.configureSSO(t)

	// An admin with the right code is not an owner, and gets the same answer
	// as a wrong code.
	ip := map[string]string{"X-Forwarded-For": "recovery-" + uuid.NewString()}
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": code,
	}, ip)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("admin with the code = %d, want 401", rec.Code)
	}
	if f.countAudit(t, "session.break_glass") != 0 {
		t.Error("a refused recovery was audited as a sign-in")
	}

	// Tenant B's owner with tenant A's code: refused, and tenant B has no
	// SSO so it has no code to check at all.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantB.Slug, "email": "admin@beta.example", "code": code,
	}, ip)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("another tenant = %d, want 401", rec.Code)
	}

	// Three failures from one source, then a 15-minute lock.
	ip = map[string]string{"X-Forwarded-For": "lockout-" + uuid.NewString()}
	for i := 1; i <= 3; i++ {
		rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
			"tenant": f.tenantA.Slug, "email": "owner@alpha.example", "code": "AAAA-AAAA-AAAA",
		}, ip)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i, rec.Code)
		}
		if left := decode(t, rec.Body)["attempts_left"]; left != float64(3-i) {
			t.Errorf("attempt %d: attempts_left = %v, want %d", i, left, 3-i)
		}
	}
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": "owner@alpha.example", "code": code,
	}, ip)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("fourth attempt, even with the right code = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("lockout carries no Retry-After")
	}
}

func sha256Of(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// A read-only workspace still lets a person record their own console state
// and leave: those writes touch nothing the tenant's standing has a claim
// on. The gate is an explicit list now, so a write is refused unless it is
// named -- "/export" somewhere in the path is not a name.
func TestReadOnlyKeepsPersonalStateAndTheDoorOut(t *testing.T) {
	f := uncachedFixture(t, nil)
	ended := time.Now().Add(-time.Hour)
	if err := f.env.DB.SetTenantPlan(context.Background(), f.tenantA.ID, "trial", &ended); err != nil {
		t.Fatal(err)
	}
	cookie := f.signIn(t, "token-a")
	same := map[string]string{"Cookie": cookie.String(), "Sec-Fetch-Site": "same-origin"}

	for _, path := range []string{
		"/api/v1/me/notifications/read",
		"/api/v1/me/releases/seen",
		"/api/v1/onboarding/dismiss",
		"/api/v1/workspaces/" + f.tenantB.Slug + "/switch",
	} {
		rec := f.accountJSON(t, http.MethodPost, path, "", map[string]any{}, same)
		if rec.Code == http.StatusLocked {
			t.Errorf("POST %s while read-only = 423; personal state and the door out must stay open", path)
		}
	}

	// A write is still a write.
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/policies", "", map[string]any{"name": "x"}, same)
	if rec.Code != http.StatusLocked {
		t.Errorf("POST /policies while read-only = %d, want 423", rec.Code)
	}
}

// The break-glass code opens the door once. Using it spends it in the same
// transaction that issues the session; the next save of the SSO
// configuration mints another.
func TestRecoveryCodeIsSingleUse(t *testing.T) {
	f := newFixture(t)
	f.addOwner(t)
	code := f.configureSSO(t)
	body := map[string]string{"tenant": f.tenantA.Slug, "email": "owner@alpha.example", "code": code}

	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first use = %d (body %s)", rec.Code, rec.Body)
	}
	first := decode(t, rec.Body)
	if first["recovery_code_consumed"] != true {
		t.Errorf("response does not say the code is spent: %v", first)
	}
	if next, _ := first["next"].(string); !strings.Contains(next, "mints a new code") {
		t.Errorf("next = %q, want the instruction to save the SSO fix", next)
	}
	if detail := f.lastAuditDetail(t, "session.break_glass"); detail["recovery_code_consumed"] != true {
		t.Errorf("audit detail = %v, want recovery_code_consumed", detail)
	}

	// The same code again, from another source: refused like a wrong one,
	// with no session issued.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", body, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("second use = %d, want 401 (body %s)", rec.Code, rec.Body)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a second use of the code set a cookie")
	}
	if f.countAudit(t, "session.break_glass") != 1 {
		t.Errorf("session.break_glass audited %d times, want 1", f.countAudit(t, "session.break_glass"))
	}

	// Saving the fix mints a fresh code, and that one works.
	fresh := f.configureSSO(t)
	if fresh == code {
		t.Fatal("re-saving SSO returned the spent code")
	}
	body["code"] = fresh
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", body, nil)
	if rec.Code != http.StatusCreated {
		t.Errorf("fresh code = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

// The lockout is also counted per (tenant, email): a caller who can pick a
// new source address on every request -- which anyone not behind a trusted
// proxy can -- still gets three tries at one owner, not three per address.
func TestRecoveryLockoutSurvivesSourceRotation(t *testing.T) {
	f := newFixture(t)
	f.addOwner(t)
	code := f.configureSSO(t)

	for i := 1; i <= 3; i++ {
		rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
			"tenant": f.tenantA.Slug, "email": "owner@alpha.example", "code": "AAAA-AAAA-AAAA",
		}, map[string]string{"X-Forwarded-For": "rotate-" + uuid.NewString()})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401 (body %s)", i, rec.Code, rec.Body)
		}
		if left := decode(t, rec.Body)["attempts_left"]; left != float64(3-i) {
			t.Errorf("attempt %d from a fresh source: attempts_left = %v, want %d", i, left, 3-i)
		}
	}
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": "owner@alpha.example", "code": code,
	}, map[string]string{"X-Forwarded-For": "rotate-" + uuid.NewString()})
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("fourth attempt from a fourth source, right code = %d, want 429 (body %s)", rec.Code, rec.Body)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("lockout carries no Retry-After")
	}
	if len(rec.Result().Cookies()) != 0 || f.countAudit(t, "session.break_glass") != 0 {
		t.Error("a locked-out attempt signed someone in")
	}

	// Per identity, not per tenant: another address in the same tenant is
	// not locked by the owner's attempts.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/auth/recovery", "", map[string]string{
		"tenant": f.tenantA.Slug, "email": "admin@alpha.example", "code": "AAAA-AAAA-AAAA",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("another identity = %d, want 401", rec.Code)
	}
}
