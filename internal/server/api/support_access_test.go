package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Vendor support access: a platform operator enters a workspace only while
// its owner has granted it, the grant is the owner's behind step-up, and a
// support session ends with the grant.

const supportPath = "/api/v1/support-access"

// supportSessionWorks reports whether a support session cookie still reads
// the workspace.
func (f *fixture) supportSessionWorks(t *testing.T, session *http.Cookie) bool {
	t.Helper()
	return f.supportSessionStatus(t, session) == http.StatusOK
}

// supportSessionStatus is the status GET /api/v1/session answers a support
// session cookie with.
func (f *fixture) supportSessionStatus(t *testing.T, session *http.Cookie) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(session)
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	out := httptest.NewRecorder()
	f.server.ServeHTTP(out, req)
	return out.Code
}

// TestARegrantDoesNotReviveTheSessionOfAnExpiredGrant: grant, enter, let the
// grant expire, grant again. The token from the first entry answers 401;
// only a fresh entry gets in.
func TestARegrantDoesNotReviveTheSessionOfAnExpiredGrant(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	enter := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/enter"
	why := map[string]any{"reason": "owner reported a failed policy publish"}
	ctx := t.Context()

	enterOnce := func(when string) *http.Cookie {
		t.Helper()
		rec := f.operatorReq(t, http.MethodPost, enter, why, cookie, nil)
		s := responseCookie(rec, "dlp_session")
		if rec.Code != http.StatusCreated || s == nil {
			t.Fatalf("%s: enter = %d %s", when, rec.Code, rec.Body)
		}
		if code := f.supportSessionStatus(t, s); code != http.StatusOK {
			t.Fatalf("%s: the new session answers %d, want 200", when, code)
		}
		return s
	}

	// 1-2. Granted; support enters and holds a session token.
	if _, err := f.env.DB.GrantSupportAccess(ctx, f.tenantA.ID, uuid.Nil, time.Hour, "ticket 4471", time.Now()); err != nil {
		t.Fatal(err)
	}
	old := enterOnce("first entry")

	// 3. The grant expires.
	if _, err := f.env.AdminConn(t).Exec(ctx, `
		update tenant_support_access
		set granted_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
		where tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if code := f.supportSessionStatus(t, old); code != http.StatusUnauthorized {
		t.Fatalf("after expiry the old token answers %d, want 401", code)
	}

	// 4. Granted again.
	if _, err := f.env.DB.GrantSupportAccess(ctx, f.tenantA.ID, uuid.Nil, time.Hour, "ticket 4472", time.Now()); err != nil {
		t.Fatal(err)
	}

	// 5. The old token stays dead; only a fresh entry works.
	if code := f.supportSessionStatus(t, old); code != http.StatusUnauthorized {
		t.Errorf("after the regrant the old token answers %d, want 401", code)
	}
	fresh := enterOnce("entry after the regrant")
	if fresh.Value == old.Value {
		t.Error("the fresh entry reissued the old token")
	}
	if code := f.supportSessionStatus(t, old); code != http.StatusUnauthorized {
		t.Errorf("after a fresh entry the old token answers %d, want 401", code)
	}
}

func (f *fixture) supportUsers(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from users where tenant_id = $1 and email = $2`,
		f.tenantA.ID, store.SupportUserEmail).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSupportEntryNeedsALiveGrantFromTheOwner(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	enter := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/enter"
	why := map[string]any{"reason": "owner reported a failed policy publish"}
	ctx := t.Context()

	refused := func(when string, wantRefusals int) {
		t.Helper()
		rec := f.operatorReq(t, http.MethodPost, enter, why, cookie, nil)
		if rec.Code != http.StatusForbidden || codeOf(rec) != "support_access_not_granted" ||
			!strings.Contains(rec.Body.String(), "This workspace hasn't granted support access") {
			t.Fatalf("%s: enter = %d %s, want 403 support_access_not_granted", when, rec.Code, rec.Body)
		}
		if got := f.platformAuditActors(t, "platform.tenant.enter_refused"); len(got) != wantRefusals || got[len(got)-1] != operatorEmail {
			t.Errorf("%s: platform refusal audit = %v, want %d by the operator", when, got, wantRefusals)
		}
		if n := f.countAudit(t, "platform.support.enter_refused"); n != wantRefusals {
			t.Errorf("%s: workspace refusal audit rows = %d, want %d", when, n, wantRefusals)
		}
		if d := f.lastAuditDetail(t, "platform.support.enter_refused"); d["operator"] != operatorEmail ||
			d["reason"] != "owner reported a failed policy publish" {
			t.Errorf("%s: the workspace's refusal row = %v", when, d)
		}
	}
	entered := func(when string) *http.Cookie {
		t.Helper()
		rec := f.operatorReq(t, http.MethodPost, enter, why, cookie, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: enter = %d %s", when, rec.Code, rec.Body)
		}
		s := responseCookie(rec, "dlp_session")
		if s == nil || !f.supportSessionWorks(t, s) {
			t.Fatalf("%s: no working support session", when)
		}
		return s
	}

	// Never granted: refused, audited on both chains, and nothing is created
	// in the workspace.
	refused("never granted", 1)
	if n := f.supportUsers(t); n != 0 {
		t.Errorf("a refused entry created the support user (%d)", n)
	}
	if n := f.countAudit(t, "platform.support.enter"); n != 0 {
		t.Errorf("a refused entry was audited as an entry (%d)", n)
	}

	// Granted for an hour: allowed, and the session ends no later than the grant.
	grant, err := f.env.DB.GrantSupportAccess(ctx, f.tenantA.ID, uuid.Nil, time.Hour, "ticket 4471", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	session := entered("granted")
	if n := f.countAudit(t, "platform.support.enter"); n != 1 {
		t.Errorf("entry audit rows = %d, want 1", n)
	}
	var sessionEnds time.Time
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select expires_at from sessions where token_hash = $1`, store.HashSessionToken(session.Value)).Scan(&sessionEnds); err != nil {
		t.Fatal(err)
	}
	if sessionEnds.After(*grant.ExpiresAt) {
		t.Errorf("the support session ends at %v, after the grant at %v", sessionEnds, grant.ExpiresAt)
	}

	// The grant expires: the live session stops working and entry is refused.
	if _, err := f.env.AdminConn(t).Exec(ctx, `
		update tenant_support_access
		set granted_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
		where tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if f.supportSessionWorks(t, session) {
		t.Error("the support session outlived the grant's expiry")
	}
	refused("after expiry", 2)

	// Granted again, then revoked: the session ends and entry is refused.
	if _, err := f.env.DB.GrantSupportAccess(ctx, f.tenantA.ID, uuid.Nil, 24*time.Hour, "ticket 4472", time.Now()); err != nil {
		t.Fatal(err)
	}
	if f.supportSessionWorks(t, session) {
		t.Error("a new grant revived a session that ended with the old one")
	}
	session = entered("granted again")
	_, revoked, ended, err := f.env.DB.RevokeSupportAccess(ctx, f.tenantA.ID, uuid.Nil, time.Now())
	if err != nil || !revoked || ended != 1 {
		t.Fatalf("revoke = %v, %d sessions ended, %v; want true, 1", revoked, ended, err)
	}
	if f.supportSessionWorks(t, session) {
		t.Error("the support session outlived the revoke")
	}
	refused("after revoke", 3)
}

func TestOnlyTheOwnerGrantsSupportAccessAndWithAStepUp(t *testing.T) {
	f := newFixture(t)
	grant := map[string]any{"duration": "1d", "reason": "ticket 4471: policy publish fails"}

	// Everyone reads it; it starts off.
	for _, tok := range []string{"token-a", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, supportPath, tok)
		if rec.Code != http.StatusOK || decode(t, rec.Body)["active"] != false {
			t.Fatalf("GET as %s = %d %s, want off", tok, rec.Code, rec.Body)
		}
	}

	// An admin or an auditor cannot grant, revoke or dismiss.
	for _, tok := range []string{"token-a", "token-a-auditor"} {
		if rec := f.sendJSON(t, http.MethodPut, supportPath, tok, grant); rec.Code != http.StatusForbidden {
			t.Errorf("PUT as %s = %d, want 403", tok, rec.Code)
		}
		if rec := f.do(t, http.MethodDelete, supportPath, tok); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE as %s = %d, want 403", tok, rec.Code)
		}
		if rec := f.do(t, http.MethodPost, supportPath+"/notice/dismiss", tok); rec.Code != http.StatusForbidden {
			t.Errorf("dismiss as %s = %d, want 403", tok, rec.Code)
		}
	}
	// Nor can an admin's console session.
	admin := f.signIn(t, "token-a")
	if rec := f.idReq(t, http.MethodPut, supportPath, admin, grant, reason(goodReason)); rec.Code != http.StatusForbidden || codeOf(rec) == "step_up_required" {
		t.Errorf("admin session PUT = %d %s, want a plain 403", rec.Code, rec.Body)
	}

	owner := f.owner(t)
	cookie := f.sessionFor(t, owner)
	if rec := f.idReq(t, http.MethodGet, supportPath, cookie, nil, nil); rec.Code != http.StatusOK || decode(t, rec.Body)["active"] != false {
		t.Fatalf("GET as the owner = %d %s, want off", rec.Code, rec.Body)
	}

	// The body is checked before the owner is asked to step up.
	for name, body := range map[string]any{
		"unknown duration": map[string]any{"duration": "1w", "reason": "ticket 4471: policy publish fails"},
		"short reason":     map[string]any{"duration": "1h", "reason": "help"},
	} {
		if rec := f.idReq(t, http.MethodPut, supportPath, cookie, body, reason(goodReason)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
	// No fresh factor: asked to step up, nothing granted.
	rec := f.idReq(t, http.MethodPut, supportPath, cookie, grant, reason(goodReason))
	if rec.Code != http.StatusForbidden || codeOf(rec) != "step_up_required" {
		t.Fatalf("owner without a factor = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	if a, _ := f.env.DB.GetSupportAccess(t.Context(), f.tenantA.ID); a.ActiveAt(time.Now()) {
		t.Fatal("granted without a step-up")
	}
	if n := f.countAudit(t, "support_access.grant"); n != 0 {
		t.Errorf("a refused grant was audited (%d)", n)
	}

	// With a fresh factor and a typed reason: granted for a day, by the owner.
	f.enrolTOTP(t, cookie)
	rec = f.idReq(t, http.MethodPut, supportPath, cookie, grant, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("owner grant = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	access, _ := body["support_access"].(map[string]any)
	if body["active"] != true || access["granted_by_email"] != owner.Email ||
		access["reason"] != "ticket 4471: policy publish fails" {
		t.Errorf("grant response = %v", body)
	}
	a, err := f.env.DB.GetSupportAccess(t.Context(), f.tenantA.ID)
	if err != nil || a.ExpiresAt == nil {
		t.Fatal(a, err)
	}
	if left := time.Until(*a.ExpiresAt); left < 23*time.Hour || left > 24*time.Hour+time.Minute {
		t.Errorf("a one-day grant ends in %v", left)
	}
	if n := f.countAudit(t, "support_access.grant"); n != 1 {
		t.Errorf("grant audit rows = %d, want 1", n)
	}
	if d := f.lastAuditDetail(t, "support_access.grant"); d["duration"] != "1d" || d["reason"] != "ticket 4471: policy publish fails" {
		t.Errorf("grant audit detail = %v", d)
	}
	if n := f.countAudit(t, "stepup.authorise"); n < 1 {
		t.Error("the grant's step-up was not audited")
	}

	// Revoking needs the typed reason too.
	if rec := f.idReq(t, http.MethodDelete, supportPath, cookie, nil, nil); rec.Code != http.StatusForbidden || codeOf(rec) != "step_up_required" {
		t.Errorf("revoke without a reason = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	rec = f.idReq(t, http.MethodDelete, supportPath, cookie, nil, reason(goodReason))
	if rec.Code != http.StatusOK || decode(t, rec.Body)["active"] != false {
		t.Fatalf("owner revoke = %d %s", rec.Code, rec.Body)
	}
	if n := f.countAudit(t, "support_access.revoke"); n != 1 {
		t.Errorf("revoke audit rows = %d, want 1", n)
	}
	rec = f.do(t, http.MethodGet, supportPath, "token-a-auditor")
	access, _ = decode(t, rec.Body)["support_access"].(map[string]any)
	if access["revoked_by_email"] != owner.Email {
		t.Errorf("after revoke the auditor reads %v", access)
	}

	// Dismissing the notice is the owner's and grants nothing.
	rec = f.idReq(t, http.MethodPost, supportPath+"/notice/dismiss", cookie, nil, nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["active"] != false {
		t.Errorf("owner dismiss = %d %s", rec.Code, rec.Body)
	}
}
