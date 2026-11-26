package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// 0131's two-person break-glass rule through the HTTP surface: with
// breakglass_two_person on, a request is queued as a change approval and
// tells every owner and admin; the grant exists only when a second,
// different, step-up-proven approver approves. Fixtures and the bgActivate
// helper follow breakglass_test.go; the step-up shape follows the
// identity_test.go and changeapprovals_test.go weakening tests.

func enableTwoPersonBreakGlass(t *testing.T, az *authzFixture, extra map[string]any) {
	t.Helper()
	body := map[string]any{"breakglass_two_person": true}
	for k, v := range extra {
		body[k] = v
	}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a-owner", body); rec.Code != http.StatusOK {
		t.Fatalf("enable two-person break-glass = %d %s", rec.Code, rec.Body)
	}
}

// The queued path end to end: nothing is elevated until the second person
// decides, and both parties are on the record.
func TestTwoPersonBreakGlassIsQueued(t *testing.T) {
	az := newAuthzFixture(t)
	enableTwoPersonBreakGlass(t, az, nil)

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 45)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two-person request = %d, want 202: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["queued"] != true {
		t.Fatalf("queued response = %v, want queued: true", body)
	}
	a := body["change_approval"].(map[string]any)
	if a["status"] != "pending" {
		t.Fatalf("queued approval = %v, want pending", a)
	}
	approvalID, _ := a["id"].(string)

	// Nothing elevated yet: the requester holds no grant.
	if list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body); len(list["grants"].([]any)) != 0 {
		t.Errorf("requester's grants after the queue = %v, want none", list)
	}

	// Everyone privileged was told at the request.
	for _, token := range []string{"token-a-owner", "token-a"} {
		feed := decode(t, az.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", token).Body)
		told := false
		for _, n := range feed["notifications"].([]any) {
			if n.(map[string]any)["title"] == "Break-glass elevation requested" {
				told = true
			}
		}
		if !told {
			t.Errorf("%s was not told of the request: %v", token, feed)
		}
	}

	// The requester cannot decide the request; the grant is not created.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approvalID+"/approve",
		"token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("self-approval = %d, want 403: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 0 {
		t.Errorf("break_glass.activate rows after a refused self-approval = %d, want 0", n)
	}

	// The second person, a different owner with a fresh factor and a reason:
	// the grant is created inside the approval's transaction.
	cookie := az.ssoSession(t)
	rec = az.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approvalID+"/approve",
		cookie, map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["status"]; got != "approved" {
		t.Fatalf("approval after the decision = %v, want approved", got)
	}

	// The requester now holds a live grant; the approval's audit names
	// both parties.
	if list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body); len(list["grants"].([]any)) != 1 {
		t.Fatalf("requester's grants after the approval = %v, want 1 live grant", list)
	}
	if n := az.countAudit(t, "change_approval.approve"); n != 1 {
		t.Errorf("change_approval.approve rows = %d, want 1", n)
	}
	approve := az.lastAuditDetail(t, "change_approval.approve")
	if approve["requested_by"] != "analyst@alpha.example" || approve["approver"] != "owner@alpha.example" {
		t.Errorf("change_approval.approve detail = %v, want both the requester and the approver", approve)
	}
	// The activation was announced, with the grant's own row in the audit
	// log as well.
	if n := az.countAudit(t, "break_glass.activate"); n != 2 {
		t.Errorf("break_glass.activate rows = %d, want 2 (the grant and the approver's)", n)
	}
	feed := decode(t, az.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-a-owner").Body)
	started := false
	for _, n := range feed["notifications"].([]any) {
		if n.(map[string]any)["title"] == "Break-glass access started" {
			started = true
		}
	}
	if !started {
		t.Errorf("owner was not told the grant activated: %v", feed)
	}
	if _, err := az.env.DB.VerifyAuditChain(context.Background(), az.tenantA.ID); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

// A veto leaves nothing behind: no grant, no activation row, the request
// denied.
func TestTwoPersonBreakGlassDenyLeavesNothing(t *testing.T) {
	az := newAuthzFixture(t)
	enableTwoPersonBreakGlass(t, az, nil)

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two-person request = %d, want 202: %s", rec.Code, rec.Body)
	}
	approvalID, _ := decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)

	// Denying is a veto, not an act on the grant: no step-up, no gate.
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approvalID+"/deny",
		"token-a", map[string]any{"note": "not now"})
	if rec.Code != http.StatusOK {
		t.Fatalf("deny = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["status"]; got != "denied" {
		t.Fatalf("request after the veto = %v, want denied", got)
	}
	if list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body); len(list["grants"].([]any)) != 0 {
		t.Errorf("requester's grants after the veto = %v, want none", list)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 0 {
		t.Errorf("break_glass.activate rows after a veto = %d, want 0", n)
	}
}

// The cap is read at the decision, not the request: an owner who tightens
// it between the two shortens the window the approval grants.
func TestTwoPersonCapTightensAtApproval(t *testing.T) {
	az := newAuthzFixture(t)
	enableTwoPersonBreakGlass(t, az, map[string]any{"breakglass_max_minutes": 60})

	// 90 is past the 60-minute cap: refused at the request.
	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 90)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("90 minutes against a 60 cap = %d, want 400: %s", rec.Code, rec.Body)
	}
	// 45 is inside: queued.
	rec = bgActivate(t, az.fixture, "token-a-analyst", bgReason, 45)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("45 minutes queued = %d, want 202: %s", rec.Code, rec.Body)
	}
	approvalID, _ := decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)

	// The owner tightens the cap to 30 before the decision.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a-owner",
		map[string]any{"breakglass_max_minutes": 30}); rec.Code != http.StatusOK {
		t.Fatalf("tighten the cap = %d, want 200: %s", rec.Code, rec.Body)
	}

	cookie := az.ssoSession(t)
	rec = az.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approvalID+"/approve",
		cookie, map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d, want 200: %s", rec.Code, rec.Body)
	}

	// The window is what the cap allows at the decision: about 30 minutes,
	// not the 45 requested.
	list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body)
	grants, _ := list["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("requester's grants = %v, want 1", list)
	}
	g := grants[0].(map[string]any)
	reqAt, err := time.Parse(time.RFC3339, g["requested_at"].(string))
	if err != nil {
		t.Fatalf("requested_at %v: %v", g["requested_at"], err)
	}
	expAt, err := time.Parse(time.RFC3339, g["expires_at"].(string))
	if err != nil {
		t.Fatalf("expires_at %v: %v", g["expires_at"], err)
	}
	window := expAt.Sub(reqAt)
	if window < 29*time.Minute || window > 31*time.Minute {
		t.Errorf("grant window = %v, want about 30 minutes (the cap tightened between request and approval)", window)
	}
}

// The direct path (the rule off) is capped the same way.
func TestDirectBreakGlassHonoursTheCap(t *testing.T) {
	az := newAuthzFixture(t)
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a-owner",
		map[string]any{"breakglass_max_minutes": 60}); rec.Code != http.StatusOK {
		t.Fatalf("set the cap = %d, want 200: %s", rec.Code, rec.Body)
	}

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 90)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("90 minutes against a 60 cap = %d, want 400: %s", rec.Code, rec.Body)
	}
	rec = bgActivate(t, az.fixture, "token-a-analyst", bgReason, 45)
	if rec.Code != http.StatusCreated {
		t.Fatalf("45 minutes = %d, want 201: %s", rec.Code, rec.Body)
	}
	g := decode(t, rec.Body)
	reqAt, _ := time.Parse(time.RFC3339, g["requested_at"].(string))
	expAt, _ := time.Parse(time.RFC3339, g["expires_at"].(string))
	if w := expAt.Sub(reqAt); w < 44*time.Minute || w > 46*time.Minute {
		t.Errorf("grant window = %v, want about 45 minutes", w)
	}
}

// The two settings round-trip on the sign-in settings endpoint, and the
// weakenings of both owe step-up while the tightenings ask for nothing.
func TestBreakGlassTwoPersonSettingRoundTrip(t *testing.T) {
	f := newFixture(t)
	get := func() map[string]any {
		rec := f.do(t, http.MethodGet, "/api/v1/security/identity", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}

	// Defaults: the rule off, the 120-minute ceiling.
	s := get()
	if s["breakglass_two_person"] != false || s["breakglass_max_minutes"] != float64(120) {
		t.Fatalf("defaults = two_person %v, cap %v; want false, 120", s["breakglass_two_person"], s["breakglass_max_minutes"])
	}

	// Tightenings save without step-up, an admin token included.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
		map[string]any{"breakglass_two_person": true}); rec.Code != http.StatusOK {
		t.Fatalf("turn the rule on = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
		map[string]any{"breakglass_max_minutes": 30}); rec.Code != http.StatusOK {
		t.Fatalf("shorten the cap = %d, want 200: %s", rec.Code, rec.Body)
	}
	// Out of range, the schema's 30..120.
	for _, bad := range []any{29, 121} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
			map[string]any{"breakglass_max_minutes": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("cap %v = %d, want 400: %s", bad, rec.Code, rec.Body)
		}
	}
	s = get()
	if s["breakglass_two_person"] != true || s["breakglass_max_minutes"] != float64(30) {
		t.Fatalf("after the tightenings = %v, want the rule on and the cap 30", s)
	}

	// The console session has the factor fresh; the two weakenings are
	// still refused without the typed reason.
	cookie := f.ssoSession(t)
	weaken := map[string]any{"breakglass_two_person": false, "breakglass_max_minutes": 90}
	rec := f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie, weaken, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Errorf("turning the rule off / lengthening the cap without a reason = %d %s, want 403 step_up_required",
			rec.Code, rec.Body)
	}
	if s = get(); s["breakglass_two_person"] != true || s["breakglass_max_minutes"] != float64(30) {
		t.Errorf("a refused weakening changed the settings: %v", s)
	}
	rec = f.idReq(t, http.MethodPut, "/api/v1/security/identity", cookie, weaken, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("the weakening with step-up = %d, want 200: %s", rec.Code, rec.Body)
	}
	s = get()
	if s["breakglass_two_person"] != false || s["breakglass_max_minutes"] != float64(90) {
		t.Fatalf("after the weakening = %v, want the rule off and the cap 90", s)
	}
}

// The 409 shape: a grant that went live while the request waited cannot be
// applied at the decision. (Covered by the executor's Apply refusing a live
// holder; here the refusal is asserted through the store error the handler
// maps.)
func TestQueuedBreakGlassRefusedWhenTheGrantWentLiveMeanwhile(t *testing.T) {
	az := newAuthzFixture(t)
	enableTwoPersonBreakGlass(t, az, nil)

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two-person request = %d, want 202: %s", rec.Code, rec.Body)
	}
	approvalID, _ := decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)

	// Turn the rule off and let the requester elevate directly -- the
	// approval is still pending for a grant that now already exists.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a-owner",
		map[string]any{"breakglass_two_person": false}); rec.Code != http.StatusOK {
		t.Fatalf("turn the rule off = %d: %s", rec.Code, rec.Body)
	}
	if rec := bgActivate(t, az.fixture, "token-a-analyst", "another long enough reason", 30); rec.Code != http.StatusCreated {
		t.Fatalf("direct activation = %d, want 201: %s", rec.Code, rec.Body)
	}

	cookie := az.ssoSession(t)
	rec = az.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approvalID+"/approve",
		cookie, map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve against a live grant = %d, want 409: %s", rec.Code, rec.Body)
	}
	// The decision stayed pending; nothing was forced on the holder.
	if list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body); len(list["grants"].([]any)) != 1 {
		t.Errorf("requester's grants = %v, want the one direct grant", list)
	}
}
