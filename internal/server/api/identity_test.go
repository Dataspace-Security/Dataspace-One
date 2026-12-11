package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/totp"
	"github.com/google/uuid"
)

// Identity and console security: the MFA requirement and gate, TOTP,
// step-up, the IP allow-list, the idle timeout and the owner's view of
// every session. Passkeys are in passkeys_test.go and SAML in
// saml_test.go.

const goodReason = "Rotating after the laptop theft on Tuesday"

// idReq is a console request: session cookie, same-origin, JSON body, and
// whatever extra headers the case needs (X-Forwarded-For names the source).
func (f *fixture) idReq(t *testing.T, method, path string, cookie *http.Cookie, body any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		buf = bytes.NewReader(b)
	} else {
		buf = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func reason(r string) map[string]string {
	return map[string]string{api.StepUpReasonHeader: url.QueryEscape(r)}
}

// userIn finds a fixture user by email in tenant A.
func (f *fixture) userIn(t *testing.T, email string) store.User {
	t.Helper()
	u, err := f.env.DB.UserByEmail(context.Background(), f.tenantA.ID, email)
	if err != nil {
		t.Fatalf("user %s: %v", email, err)
	}
	return u
}

// sessionFor mints a session cookie straight from the store, for a user
// the stub verifier has no token for (an owner).
func (f *fixture) sessionFor(t *testing.T, u store.User) *http.Cookie {
	t.Helper()
	_, token, err := f.env.DB.CreateSession(context.Background(), u.TenantID, u.ID, "test", "192.0.2.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: api.SessionCookie, Value: token}
}

func (f *fixture) owner(t *testing.T) store.User {
	t.Helper()
	u, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "owner-" + uuid.NewString()[:6] + "@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

// enrolTOTP sets up an authenticator app on the session's user and returns
// its secret and the time step the confirming code spent.
func (f *fixture) enrolTOTP(t *testing.T, cookie *http.Cookie) ([]byte, int64) {
	t.Helper()
	rec := f.idReq(t, http.MethodPost, "/api/v1/me/mfa/totp/enroll", cookie, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Secret     string `json:"secret"`
		OTPAuthURL string `json:"otpauth_url"`
		QR         string `json:"qr_data_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.OTPAuthURL, "otpauth://totp/") || !strings.HasPrefix(out.QR, "data:image/png;base64,") {
		t.Errorf("enrolment = %+v", out)
	}
	secret, err := totp.DecodeSecret(out.Secret)
	if err != nil {
		t.Fatal(err)
	}
	step := totp.Step(time.Now())
	rec = f.idReq(t, http.MethodPost, "/api/v1/me/mfa/totp/confirm", cookie,
		map[string]string{"code": totp.HOTP(secret, uint64(step), totp.Digits)}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	// Stash the confirmed enrolment so a different session (the break-glass
	// one) can prove the same factor without re-enrolling it.
	f.ssoTotpSecret, f.ssoTotpStep = secret, step
	return secret, step
}

func (f *fixture) auditDetails(t *testing.T, action string) []string {
	t.Helper()
	rows, err := f.env.AdminConn(t).Query(context.Background(),
		`select detail::text from audit_log where tenant_id = $1 and action = $2 order by id`, f.tenantA.ID, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func (f *fixture) sessionInfo(t *testing.T, cookie *http.Cookie) map[string]any {
	t.Helper()
	rec := f.idReq(t, http.MethodGet, "/api/v1/session", cookie, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET session = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// --- Session state ------------------------------------------------------------

func TestSessionReportsItsIdentityState(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")
	s := f.sessionInfo(t, cookie)
	if s["auth_method"] != "token" || s["idle_timeout_seconds"] != float64(86400) {
		t.Errorf("session = %v", s)
	}
	mfa, _ := s["mfa"].(map[string]any)
	if mfa["required"] != false || mfa["satisfied"] != true || mfa["policy"] != "off" {
		t.Errorf("mfa = %v", mfa)
	}
}

// --- The MFA requirement --------------------------------------------------------

func TestMFAPolicyWalksAMemberThroughEnrolment(t *testing.T) {
	f := newFixture(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
		map[string]any{"mfa_required": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("set policy = %d %s", rec.Code, rec.Body)
	}
	if len(f.auditDetails(t, "identity.settings")) != 1 {
		t.Error("the policy change is not audited")
	}

	cookie := f.signIn(t, "token-a-analyst")
	rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "mfa_required" {
		t.Fatalf("before enrolment: %d %s, want 403 mfa_required", rec.Code, rec.Body)
	}
	mfa, _ := f.sessionInfo(t, cookie)["mfa"].(map[string]any)
	if mfa["required"] != true || mfa["satisfied"] != false || mfa["totp"] != false {
		t.Errorf("mfa = %v", mfa)
	}

	f.enrolTOTP(t, cookie)
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("after enrolment: %d %s", rec.Code, rec.Body)
	}
	if len(f.auditDetails(t, "mfa.totp_enrol")) != 1 {
		t.Error("the enrolment is not audited")
	}

	// "admins" leaves an analyst alone -- until they enrol a factor of
	// their own, which they are then always asked for.
	f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"mfa_required": "admins"})
	auditor := f.signIn(t, "token-a-auditor")
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", auditor, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("auditor under admins-only: %d", rec.Code)
	}
	again := f.signIn(t, "token-a-analyst")
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", again, nil, nil); errorCode(t, rec) != "mfa_required" {
		t.Errorf("a person with a factor was not asked for it: %d %s", rec.Code, rec.Body)
	}
}

func TestTOTPVerificationRefusesWrongAndReplayedCodes(t *testing.T) {
	f := newFixture(t)
	first := f.signIn(t, "token-a")
	secret, step := f.enrolTOTP(t, first)

	cookie := f.signIn(t, "token-a")
	verify := func(code string) *httptest.ResponseRecorder {
		return f.idReq(t, http.MethodPost, "/api/v1/me/mfa/verify", cookie, map[string]string{"code": code}, nil)
	}
	if rec := verify("000000"); rec.Code != http.StatusUnauthorized && totp.HOTP(secret, uint64(step+1), 6) != "000000" {
		t.Errorf("wrong code = %d", rec.Code)
	}
	if rec := verify(totp.HOTP(secret, uint64(step), 6)); rec.Code != http.StatusUnauthorized {
		t.Errorf("the code already used at enrolment = %d, want 401", rec.Code)
	}
	if len(f.auditDetails(t, "mfa.verify_failed")) < 1 {
		t.Error("failed verifications are not audited")
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); errorCode(t, rec) != "mfa_required" {
		t.Fatalf("gate open after failures: %d", rec.Code)
	}
	if rec := verify(totp.HOTP(secret, uint64(step+1), 6)); rec.Code != http.StatusOK {
		t.Fatalf("next code = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("after verifying: %d", rec.Code)
	}
	if rec := verify(totp.HOTP(secret, uint64(step+1), 6)); rec.Code != http.StatusUnauthorized {
		t.Errorf("the same code twice = %d, want 401", rec.Code)
	}
}

func TestAddingAFactorNeedsTheExistingOneFirst(t *testing.T) {
	f := newFixture(t)
	f.enrolTOTP(t, f.signIn(t, "token-a"))

	// A fresh sign-in owes the factor; it may not plant another one.
	cookie := f.signIn(t, "token-a")
	for _, path := range []string{"/api/v1/me/mfa/totp/enroll", "/api/v1/me/passkeys/register/begin"} {
		rec := f.idReq(t, http.MethodPost, path, cookie, nil, nil)
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "mfa_required" {
			t.Errorf("%s while the factor is owed = %d %s", path, rec.Code, rec.Body)
		}
	}
	// Someone with no factor yet is walked into enrolment, not refused.
	if rec := f.idReq(t, http.MethodPost, "/api/v1/me/mfa/totp/enroll", f.signIn(t, "token-a-analyst"), nil, nil); rec.Code != http.StatusOK {
		t.Errorf("someone without a factor could not start one: %d", rec.Code)
	}
}

func TestMFAEndpointsAreForSessionsOnly(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/me/mfa", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("an API credential reached /me/mfa: %d", rec.Code)
	}
}

// --- Step-up --------------------------------------------------------------------

func TestStepUpGuardsPolicyDeletion(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "Block Aadhaar to USB", true)
	path := "/api/v1/policies/" + pid
	cookie := f.signIn(t, "token-a")

	// No factor at all: told to enrol one.
	rec := f.idReq(t, http.MethodDelete, path, cookie, nil, reason(goodReason))
	body := decode(t, rec.Body)
	if rec.Code != http.StatusForbidden || body["code"] != "step_up_required" || body["enrolled"] != false {
		t.Fatalf("without a factor = %d %v", rec.Code, body)
	}

	// Enrolling proves the factor just now; a reason is still needed.
	f.enrolTOTP(t, cookie)
	rec = f.idReq(t, http.MethodDelete, path, cookie, nil, nil)
	body = decode(t, rec.Body)
	if rec.Code != http.StatusForbidden || body["factor_fresh"] != true {
		t.Fatalf("without a reason = %d %v", rec.Code, body)
	}
	if rec := f.idReq(t, http.MethodDelete, path, cookie, nil, reason("because")); errorCode(t, rec) != "step_up_required" {
		t.Errorf("a too-short reason = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, path, cookie, nil, reason(strings.Repeat("x", 501))); rec.Code != http.StatusBadRequest {
		t.Errorf("a too-long reason = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, path, cookie, nil, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("with a fresh factor and a reason = %d %s", rec.Code, rec.Body)
	}

	details := f.auditDetails(t, "policy.delete")
	if len(details) != 1 || !strings.Contains(details[0], goodReason) || !strings.Contains(details[0], `"step_up"`) {
		t.Errorf("policy.delete audit = %v, want the step-up reason on it", details)
	}
	if got := f.auditDetails(t, "stepup.authorise"); len(got) != 1 || !strings.Contains(got[0], "policy.delete") {
		t.Errorf("stepup.authorise = %v", got)
	}
}

func TestStepUpNeedsAFactorProvenInTheLastFiveMinutes(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "Stale proof", true)
	cookie := f.signIn(t, "token-a")
	secret, step := f.enrolTOTP(t, cookie)

	// Age the proof past the window.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update sessions set mfa_at = now() - interval '6 minutes' where token_hash = $1`,
		store.HashSessionToken(cookie.Value)); err != nil {
		t.Fatal(err)
	}
	rec := f.idReq(t, http.MethodDelete, "/api/v1/policies/"+pid, cookie, nil, reason(goodReason))
	body := decode(t, rec.Body)
	if rec.Code != http.StatusForbidden || body["factor_fresh"] != false || body["enrolled"] != true {
		t.Fatalf("stale proof = %d %v", rec.Code, body)
	}
	rec = f.idReq(t, http.MethodPost, "/api/v1/me/mfa/verify", cookie,
		map[string]string{"code": totp.HOTP(secret, uint64(step+1), 6)}, nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["step_up_until"] == nil {
		t.Fatalf("verify = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/policies/"+pid, cookie, nil, reason(goodReason)); rec.Code != http.StatusOK {
		t.Errorf("after proving again = %d %s", rec.Code, rec.Body)
	}
}

func TestEveryHighRiskActionAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	owner := f.owner(t)
	cookie := f.sessionFor(t, owner)
	pid, _ := f.policy(t, "For the exception", true)
	week := f.fileException(t, "exception:week", "1w", uuid.MustParse(pid))
	rx := newHookReceiver(t, http.StatusOK)
	rec, hook := f.createWebhook(t, "token-a", rx.URL, "incident.created")
	if hook == nil {
		t.Fatalf("create webhook = %d %s", rec.Code, rec.Body)
	}
	hookID := endpointID(t, hook)
	device := f.firstDevice(t).String()
	// Break-glass is the lower roles' elevation; an owner has nothing to
	// elevate to.
	analyst := f.signIn(t, "token-a-analyst")

	for name, c := range map[string]struct {
		method, path string
		body         any
		as           *http.Cookie
	}{
		"emergency stop":           {http.MethodPut, "/api/v1/enforcement", map[string]any{"disabled": true, "reason": "bad rule"}, nil},
		"tamper protection off":    {http.MethodPut, "/api/v1/security/agent", map[string]any{"tamper_protection": false}, nil},
		"rotate agent secrets":     {http.MethodPost, "/api/v1/security/agent/rotate", map[string]any{"reason": "leak"}, nil},
		"rotate webhook secret":    {http.MethodPost, "/api/v1/webhooks/" + hookID + "/rotate", nil, nil},
		"reveal uninstall code":    {http.MethodPost, "/api/v1/devices/" + device + "/uninstall-code", map[string]any{"reason": "helpdesk"}, nil},
		"break-glass":              {http.MethodPost, "/api/v1/break-glass", map[string]any{"reason": "incident 42 needs it", "minutes": 30}, analyst},
		"delete a policy":          {http.MethodDelete, "/api/v1/policies/" + pid, nil, nil},
		"exception for a week":     {http.MethodPost, "/api/v1/approvals/" + week.ID.String() + "/decide", map[string]any{"approve": true}, nil},
		"mint a recovery code":     {http.MethodPost, "/api/v1/security/recovery-code", nil, nil},
		"reset a member's factors": {http.MethodDelete, "/api/v1/users/" + f.userIn(t, "analyst@alpha.example").ID.String() + "/mfa", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			as := cookie
			if c.as != nil {
				as = c.as
			}
			rec := f.idReq(t, c.method, c.path, as, c.body, reason(goodReason))
			if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
				t.Errorf("%s %s = %d %s, want 403 step_up_required", c.method, c.path, rec.Code, rec.Body)
			}
		})
	}

	// The safe directions never wait.
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/agent", cookie,
		map[string]any{"tamper_protection": true}, nil); errorCode(t, rec) == "step_up_required" {
		t.Error("turning tamper protection on asked for step-up")
	}
	if rec := f.idReq(t, http.MethodPut, "/api/v1/enforcement", cookie,
		map[string]any{"disabled": false}, nil); errorCode(t, rec) == "step_up_required" {
		t.Error("turning enforcement back on asked for step-up")
	}
	day := f.fileException(t, "exception:day", "1d", uuid.MustParse(pid))
	if rec := f.idReq(t, http.MethodPost, "/api/v1/approvals/"+day.ID.String()+"/decide", cookie,
		map[string]any{"approve": true}, nil); rec.Code != http.StatusOK {
		t.Errorf("a one-day exception = %d %s", rec.Code, rec.Body)
	}
	// Shortening a week's request to a day is not a long exception.
	if rec := f.idReq(t, http.MethodPost, "/api/v1/approvals/"+week.ID.String()+"/decide", cookie,
		map[string]any{"approve": true, "duration": "1d"}, nil); rec.Code != http.StatusOK {
		t.Errorf("a week's request granted for a day = %d %s", rec.Code, rec.Body)
	}

	// With a fresh factor and a reason, the emergency stop goes through and
	// says why on the record.
	f.enrolTOTP(t, cookie)
	if rec := f.idReq(t, http.MethodPut, "/api/v1/enforcement", cookie,
		map[string]any{"disabled": true, "reason": "bad rule"}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("emergency stop with step-up = %d %s", rec.Code, rec.Body)
	}
	if d := f.auditDetails(t, "enforcement.disable"); len(d) != 1 || !strings.Contains(d[0], goodReason) {
		t.Errorf("enforcement.disable audit = %v", d)
	}
}

func TestAPIKeysAreNotAskedForStepUp(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "Deleted by a script", true)
	if rec := f.do(t, http.MethodDelete, "/api/v1/policies/"+pid, "token-a"); rec.Code != http.StatusOK {
		t.Errorf("a non-interactive credential = %d %s", rec.Code, rec.Body)
	}
}

func TestRemovingTheLastFactorIsRefusedWhileTheWorkspaceRequiresOne(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")
	f.enrolTOTP(t, cookie)
	f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"mfa_required": "admins"})
	rec := f.idReq(t, http.MethodDelete, "/api/v1/me/mfa/totp", cookie, nil, reason(goodReason))
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "mfa_last_factor" {
		t.Fatalf("remove the only factor = %d %s", rec.Code, rec.Body)
	}
	f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"mfa_required": "off"})
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/me/mfa/totp", cookie, nil, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("removal without a reason = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/me/mfa/totp", cookie, nil, reason(goodReason)); rec.Code != http.StatusOK {
		t.Errorf("remove = %d %s", rec.Code, rec.Body)
	}
}

func TestAdminResetsAMembersFactors(t *testing.T) {
	f := newFixture(t)
	analyst := f.signIn(t, "token-a-analyst")
	f.enrolTOTP(t, analyst)
	id := f.userIn(t, "analyst@alpha.example").ID.String()

	// An analyst cannot; an admin's API credential can (no step-up for it).
	if rec := f.do(t, http.MethodDelete, "/api/v1/users/"+id+"/mfa", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst reset = %d", rec.Code)
	}
	rec := f.do(t, http.MethodDelete, "/api/v1/users/"+id+"/mfa", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["sessions_ended"] != float64(1) {
		t.Fatalf("admin reset = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/session", analyst, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("the member's session survived = %d", rec.Code)
	}
	if len(f.auditDetails(t, "mfa.reset")) != 1 {
		t.Error("the reset is not audited")
	}
	// An admin does not reset an owner.
	owner := f.owner(t)
	if rec := f.do(t, http.MethodDelete, "/api/v1/users/"+owner.ID.String()+"/mfa", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin reset of an owner = %d", rec.Code)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/security/mfa-coverage", "token-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "analyst@alpha.example") {
		t.Errorf("coverage = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/security/mfa-coverage", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst coverage = %d", rec.Code)
	}
}

// --- IP allow-list -----------------------------------------------------------------

func from(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }

func TestIPAllowListNeverLocksTheSaverOut(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")
	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"203.0.113.0/24"}}, from("198.51.100.9"))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "ip_not_in_allowlist" {
		t.Fatalf("a list without the saver = %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{"nonsense", "0.0.0.0/0"} {
		if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
			map[string]any{"ip_allowlist": []string{bad}}, from("198.51.100.9")); rec.Code != http.StatusBadRequest {
			t.Errorf("%q = %d", bad, rec.Code)
		}
	}
	rec = f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"198.51.100.0/24", "203.0.113.7"}}, from("198.51.100.9"))
	if rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["your_ip"] != "198.51.100.9" || len(got["ip_allowlist"].([]any)) != 2 {
		t.Errorf("saved = %v", got)
	}
}

// --- The allow-list behind a load balancer the server does not trust -----

// The default fixture trusts 192.0.2.0/24, so the httptest peer is a
// configured proxy and X-Forwarded-For is believed there. A fixture that
// trusts nothing models the balancer in front of a process the operator
// never configured -trusted-proxies on: every request carries
// X-Forwarded-For, but the address the server sees is the balancer's own
// peer address and the header is ignored.

func untrustedProxyFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) {
		o.TrustedProxies = nil
	})
}

// A list that excludes the balancer is refused outright: it would lock the
// whole deployment out, and the self-lockout check had already passed
// against the balancer's address, which is exactly the hole the refusal
// exists for.
func TestIPAllowListExcludingTheUntrustedBalancerIsRefused(t *testing.T) {
	f := untrustedProxyFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"203.0.113.0/24"}}, from("203.0.113.7"))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "untrusted_forwarded_peer" {
		t.Fatalf("a list without the untrusted balancer = %d %s, want 400 untrusted_forwarded_peer", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["your_ip"] != "192.0.2.1" || got["untrusted_forwarded_peer"] != true {
		t.Errorf("refusal carries the peer and the flag: %v", got)
	}

	// Nothing was saved: the workspace still admits everyone.
	got := decode(t, f.idReq(t, http.MethodGet, "/api/v1/security/identity", cookie, nil, from("203.0.113.7")).Body)
	if list, _ := got["ip_allowlist"].([]any); len(list) != 0 {
		t.Errorf("the list was saved anyway: %v", got["ip_allowlist"])
	}
	// ... and the page keeps saying so.
	if got["untrusted_forwarded_peer"] != true {
		t.Errorf("GET carries the flag while the peer is untrusted: %v", got)
	}
}

// A list that still admits the balancer is refused too: under an untrusted
// peer every non-empty list would be managed against the proxy's address,
// and through it everyone. Only clearing the list saves.
func TestIPAllowListAdmittingTheUntrustedBalancerIsAlsoRefused(t *testing.T) {
	f := untrustedProxyFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"192.0.2.0/24"}}, from("203.0.113.7"))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "untrusted_forwarded_peer" {
		t.Fatalf("a list that admits the untrusted balancer = %d %s, want 400 untrusted_forwarded_peer", rec.Code, rec.Body)
	}

	// ... but clearing the list saves: empty means "admit everyone", and
	// that is the one save that is not a decision about addresses behind
	// the proxy.
	rec = f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{}}, from("203.0.113.7"))
	if rec.Code != http.StatusOK {
		t.Fatalf("clearing the list = %d %s, want 200", rec.Code, rec.Body)
	}
}

// The configured deployment: the peer is a trusted proxy, the header is
// believed, and the flag is not set.
func TestIPAllowListSaveWithTrustedProxyIsUnmarked(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"203.0.113.0/24"}}, from("203.0.113.7"))
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted save = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["untrusted_forwarded_peer"] != nil || got["your_ip"] != "203.0.113.7" {
		t.Errorf("trusted save carries the flag or the wrong address: %v", got)
	}
	if got := decode(t, f.idReq(t, http.MethodGet, "/api/v1/security/identity", cookie, nil, from("203.0.113.7")).Body); got["untrusted_forwarded_peer"] != nil {
		t.Errorf("trusted GET carries the flag: %v", got)
	}
}

// A direct connection: no X-Forwarded-For, nothing to flag, and the plain
// self-lockout rule untouched.
func TestIPAllowListSaveFromADirectConnectionIsUnmarked(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	got := decode(t, f.idReq(t, http.MethodGet, "/api/v1/security/identity", cookie, nil, nil).Body)
	if got["untrusted_forwarded_peer"] != nil {
		t.Errorf("a direct connection carries the flag: %v", got)
	}
	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"203.0.113.0/24"}}, nil)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "ip_not_in_allowlist" {
		t.Fatalf("a list without the direct peer = %d %s, want the plain refusal", rec.Code, rec.Body)
	}
}

func TestIPAllowListIsEnforcedOnConsoleAndAPI(t *testing.T) {
	f := newFixture(t)
	inside, outside := from("198.51.100.9"), from("192.0.2.200")
	cookie := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"198.51.100.0/24"}}, inside); rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body)
	}

	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, inside); rec.Code != http.StatusOK {
		t.Errorf("session from inside = %d", rec.Code)
	}
	rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, outside)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "ip_not_allowed" {
		t.Errorf("session from outside = %d %s", rec.Code, rec.Body)
	}
	bearer := map[string]string{"Authorization": "Bearer token-a", "X-Forwarded-For": "192.0.2.200"}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", nil, nil, bearer); errorCode(t, rec) != "ip_not_allowed" {
		t.Errorf("API credential from outside = %d %s", rec.Code, rec.Body)
	}
	bearer["X-Forwarded-For"] = "198.51.100.10"
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", nil, nil, bearer); rec.Code != http.StatusOK {
		t.Errorf("API credential from inside = %d", rec.Code)
	}

	// Signing in from outside is refused, and audited.
	body, _ := json.Marshal(map[string]string{"token": "token-a-analyst"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(body))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-For", "192.0.2.200")
	signIn := httptest.NewRecorder()
	f.server.ServeHTTP(signIn, req)
	if signIn.Code != http.StatusForbidden || len(signIn.Result().Cookies()) != 0 {
		t.Errorf("sign-in from outside = %d", signIn.Code)
	}
	if len(f.auditDetails(t, "auth.ip_refused")) != 1 {
		t.Error("the refused sign-in is not audited")
	}

	// The other workspace is untouched.
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", nil, nil,
		map[string]string{"Authorization": "Bearer token-b", "X-Forwarded-For": "192.0.2.200"}); rec.Code != http.StatusOK {
		t.Errorf("tenant B from anywhere = %d", rec.Code)
	}

	// The break-glass session (SSO recovery code) is the way back in.
	owner := f.owner(t)
	_, token, err := f.env.DB.CreateBreakGlassSession(context.Background(), f.tenantA.ID, owner.ID, "ua", "192.0.2.200", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	glass := &http.Cookie{Name: api.SessionCookie, Value: token}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/security/identity", glass, nil, outside); rec.Code != http.StatusOK {
		t.Errorf("break-glass session from outside = %d %s", rec.Code, rec.Body)
	}
}

func TestPlatformClearsAnAllowListThatLockedTheWorkspaceOut(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.PlatformAdminToken = "platform-secret" })
	cookie := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"ip_allowlist": []string{"198.51.100.0/24"}}, from("198.51.100.9")); rec.Code != http.StatusOK {
		t.Fatalf("save = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodPost, "/api/v1/account/ip-allowlist/clear", nil,
		map[string]string{"tenant": f.tenantA.Slug}, map[string]string{"X-Platform-Token": "wrong"}); rec.Code == http.StatusOK {
		t.Fatal("cleared with the wrong token")
	}
	rec := f.idReq(t, http.MethodPost, "/api/v1/account/ip-allowlist/clear", nil,
		map[string]string{"tenant": f.tenantA.Slug}, map[string]string{"X-Platform-Token": "platform-secret"})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, from("192.0.2.200")); rec.Code != http.StatusOK {
		t.Errorf("after the platform cleared the list = %d", rec.Code)
	}
}

// --- Weakening sign-in asks for step-up -------------------------------------------

// both merges two header sets for idReq.
func both(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func TestWeakeningSignInAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	office := from("198.51.100.9")
	cookie := f.signIn(t, "token-a")
	secret, step := f.enrolTOTP(t, cookie)
	put := func(body map[string]any, hdr map[string]string) *httptest.ResponseRecorder {
		return f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie, body, both(office, hdr))
	}
	settings := func() string {
		rec := f.idReq(t, http.MethodGet, "/api/v1/security/identity", cookie, nil, office)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET = %d %s", rec.Code, rec.Body)
		}
		got := decode(t, rec.Body)
		b, _ := json.Marshal([]any{got["mfa_required"], got["accept_idp_mfa"], got["ip_allowlist"], got["idle_timeout_minutes"]})
		return string(b)
	}

	// Tightening never asks, even with no reason given.
	// In order: each builds on the one before.
	for _, c := range []struct {
		name string
		body map[string]any
	}{
		{"mfa off -> admins", map[string]any{"mfa_required": "admins"}},
		{"mfa admins -> all", map[string]any{"mfa_required": "all"}},
		{"stop accepting the IdP's MFA", map[string]any{"accept_idp_mfa": false}},
		{"a list where there was none", map[string]any{"ip_allowlist": []string{"198.51.100.0/24", "203.0.113.0/24"}}},
		{"dropping an entry, half-hour idle", map[string]any{"ip_allowlist": []string{"198.51.100.0/24"}, "idle_timeout_minutes": 30}},
	} {
		if rec := put(c.body, nil); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", c.name, rec.Code, rec.Body)
		}
	}
	tightened := settings()

	// Age the proof past the window: each weakening is refused, and
	// nothing is saved.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update sessions set mfa_at = now() - interval '6 minutes' where token_hash = $1`,
		store.HashSessionToken(cookie.Value)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]map[string]any{
		"mfa all -> admins":            {"mfa_required": "admins"},
		"mfa all -> off":               {"mfa_required": "off"},
		"accept the IdP's MFA":         {"accept_idp_mfa": true},
		"adding an entry":              {"ip_allowlist": []string{"198.51.100.0/24", "192.0.2.0/24"}},
		"a wider range":                {"ip_allowlist": []string{"198.51.0.0/16"}},
		"clearing the list":            {"ip_allowlist": []string{}},
		"a weakening among tightening": {"idle_timeout_minutes": 15, "ip_allowlist": []string{}},
		"a longer idle timeout":        {"idle_timeout_minutes": 60},
	} {
		rec := put(body, reason(goodReason))
		got := decode(t, rec.Body)
		if rec.Code != http.StatusForbidden || got["code"] != "step_up_required" || got["factor_fresh"] != false ||
			got["action"] != "identity.settings_weaken" {
			t.Errorf("%s with a stale factor = %d %v, want 403 step_up_required", name, rec.Code, got)
		}
	}
	if now := settings(); now != tightened {
		t.Errorf("a refused weakening changed the settings: %s, was %s", now, tightened)
	}
	if n := len(f.auditDetails(t, "identity.settings")); n != 5 {
		t.Errorf("identity.settings rows = %d, want only the five tightening saves", n)
	}
	// Narrowing further and a shorter idle timeout still need nothing.
	if rec := put(map[string]any{"ip_allowlist": []string{"198.51.100.0/25"}, "idle_timeout_minutes": 15}, nil); rec.Code != http.StatusOK {
		t.Errorf("narrowing with a stale factor = %d %s", rec.Code, rec.Body)
	}

	// Prove the factor again: the weakening goes through, with the reason
	// on the record.
	rec := f.idReq(t, http.MethodPost, "/api/v1/me/mfa/verify", cookie,
		map[string]string{"code": totp.HOTP(secret, uint64(step+1), 6)}, office)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body)
	}
	if rec := put(map[string]any{"mfa_required": "off", "accept_idp_mfa": true, "ip_allowlist": []string{}}, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("a fresh factor without a reason = %d %s", rec.Code, rec.Body)
	}
	if rec := put(map[string]any{"mfa_required": "off", "accept_idp_mfa": true, "ip_allowlist": []string{},
		"idle_timeout_minutes": 60}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("weakening with step-up = %d %s", rec.Code, rec.Body)
	}
	if got := settings(); got != `["off",true,[],60]` {
		t.Errorf("after the step-up save = %s", got)
	}
	d := f.auditDetails(t, "identity.settings")
	if last := d[len(d)-1]; !strings.Contains(last, goodReason) || !strings.Contains(last, `"step_up"`) {
		t.Errorf("identity.settings audit = %s, want the step-up on it", last)
	}
	if got := f.auditDetails(t, "stepup.authorise"); len(got) != 1 || !strings.Contains(got[0], "identity.settings_weaken") {
		t.Errorf("stepup.authorise = %v", got)
	}

	// An API credential is not asked (requireStepUp): it has no factor.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"mfa_required": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("token tightening = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"mfa_required": "off"}); rec.Code != http.StatusOK {
		t.Errorf("token weakening = %d %s", rec.Code, rec.Body)
	}
}

// --- Idle timeout ---------------------------------------------------------------------

func TestIdleTimeoutEndsTheSession(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
		map[string]any{"idle_timeout_minutes": 10}, nil); rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []int{4, 1441} {
		if rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie,
			map[string]any{"idle_timeout_minutes": bad}, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("idle %d = %d", bad, rec.Code)
		}
	}
	if got := f.sessionInfo(t, cookie)["idle_timeout_seconds"]; got != float64(600) {
		t.Errorf("idle_timeout_seconds = %v", got)
	}
	// Let the background touches from the requests above land first.
	time.Sleep(200 * time.Millisecond)
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update sessions set active_at = now() - interval '11 minutes' where token_hash = $1`,
		store.HashSessionToken(cookie.Value)); err != nil {
		t.Fatal(err)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("after eleven idle minutes = %d, want 401", rec.Code)
	}
}

// --- Sessions: the owner's view ---------------------------------------------------------

func TestAdminsSeeAndRevokeEverySession(t *testing.T) {
	f := newFixture(t)
	admin := f.signIn(t, "token-a")
	analyst := f.signIn(t, "token-a-analyst")
	ownerCookie := f.sessionFor(t, f.owner(t))

	rec := f.idReq(t, http.MethodGet, "/api/v1/sessions?all=1", admin, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list all = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Sessions []struct {
			ID, Email, UserID string
			Current           bool
		} `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, s := range list.Sessions {
		ids[s.Email] = s.ID
	}
	if ids["analyst@alpha.example"] == "" || ids["admin@alpha.example"] == "" || len(list.Sessions) != 3 {
		t.Fatalf("sessions = %+v", list.Sessions)
	}
	for _, s := range list.Sessions {
		if strings.HasSuffix(s.Email, "@beta.example") {
			t.Error("another workspace's session is listed")
		}
	}

	if rec := f.idReq(t, http.MethodGet, "/api/v1/sessions?all=1", analyst, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst list all = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/sessions/"+ids["admin@alpha.example"], analyst, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("analyst revoking the admin's session = %d, want 404", rec.Code)
	}

	var ownerID string
	for _, s := range list.Sessions {
		if strings.HasPrefix(s.Email, "owner-") {
			ownerID = s.ID
		}
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/sessions/"+ownerID, admin, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin revoking the owner's session = %d", rec.Code)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/sessions/"+ids["analyst@alpha.example"], admin, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("admin revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/session", analyst, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoked session still works = %d", rec.Code)
	}
	if d := f.auditDetails(t, "session.revoke"); len(d) != 1 || !strings.Contains(d[0], `"by_admin": true`) && !strings.Contains(d[0], `"by_admin":true`) {
		t.Errorf("session.revoke audit = %v", d)
	}
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", ownerCookie, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("owner untouched = %d", rec.Code)
	}
}
