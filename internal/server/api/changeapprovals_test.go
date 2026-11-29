package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/retention"
)

// Two-person change approval through the HTTP surface (FEAT-004). Principals
// come from newAuthzFixture: token-a is an admin, token-a-owner an owner.
// Both may configure and decide, so "a different person" is admin vs owner.
//
// These tests need Postgres (storetest.Start) and were written without being
// run; CI is the first run.

const (
	changeReason  = "reduce storage after the audit closes"
	changeEvents  = 60
	changeBackend = "/api/v1/change-approvals"
)

// setChangeMode puts action into mode for the tenant, as the admin.
func setChangeMode(t *testing.T, f *fixture, action, mode string) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, changeBackend+"/settings", "token-a",
		map[string]any{"action": action, "mode": mode})
	if rec.Code != http.StatusOK {
		t.Fatalf("set %s to %s: %d %s", action, mode, rec.Code, rec.Body)
	}
}

// requestRetentionChange asks for a retention change as the admin in
// two_person mode and returns the approval id from the 202.
func requestRetentionChange(t *testing.T, f *fixture) string {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a",
		map[string]any{"event_days": changeEvents, "reason": changeReason})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two_person retention change = %d, want 202: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	id, _ := body["approval_id"].(string)
	if id == "" || body["status"] != "pending" {
		t.Fatalf("202 body = %v, want approval_id and status pending", body)
	}
	return id
}

func eventDaysNow(t *testing.T, f *fixture) float64 {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("read retention: %d %s", rec.Code, rec.Body)
	}
	return retentionOf(t, decode(t, rec.Body))["event_days"].(float64)
}

func TestDirectModeLeavesRetentionAndEnforcementAsTheyWere(t *testing.T) {
	az := newAuthzFixture(t)

	// Default mode, nothing configured: applied at once, 200 not 202.
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"event_days": changeEvents, "reason": changeReason})
	if rec.Code != http.StatusOK {
		t.Fatalf("direct retention change = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, az.fixture); got != changeEvents {
		t.Errorf("event_days = %v, want %d applied immediately", got, changeEvents)
	}
	rec = az.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "kernel shim regression"})
	if rec.Code != http.StatusOK {
		t.Fatalf("direct enforcement disable = %d, want 200: %s", rec.Code, rec.Body)
	}

	if n := az.countAudit(t, "change_approval.request"); n != 0 {
		t.Errorf("direct mode wrote %d change_approval.request rows", n)
	}
	if n := az.countAudit(t, "retention.configure"); n != 1 {
		t.Errorf("retention.configure rows = %d, want 1", n)
	}
	list := decode(t, az.do(t, http.MethodGet, changeBackend, "token-a").Body)
	if rows, _ := list["approvals"].([]any); len(rows) != 0 {
		t.Errorf("approvals listed in direct mode: %v", rows)
	}
}

func TestTwoPersonModeAppliesOnlyAfterADifferentApproverApproves(t *testing.T) {
	az := newAuthzFixture(t)
	before := eventDaysNow(t, az.fixture)
	if before == changeEvents {
		t.Fatalf("test needs a starting event_days other than %d (default is %d)", changeEvents, retention.Defaults.EventDays)
	}
	setChangeMode(t, az.fixture, "retention.change", "two_person")

	id := requestRetentionChange(t, az.fixture)
	if got := eventDaysNow(t, az.fixture); got != before {
		t.Fatalf("event_days = %v after the request, want %v (nothing applied yet)", got, before)
	}
	if n := az.countAudit(t, "retention.configure"); n != 0 {
		t.Fatalf("retention.configure rows = %d before approval, want 0", n)
	}

	rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "ok"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, az.fixture); got != changeEvents {
		t.Errorf("event_days = %v after approval, want %d", got, changeEvents)
	}
	if n := az.countAudit(t, "retention.configure"); n != 1 {
		t.Errorf("retention.configure rows = %d after approval, want 1", n)
	}

	// Decided once.
	rec = az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Errorf("approving twice = %d, want 409", rec.Code)
	}
}

func TestTwoPersonEnforcementDisableWaitsButEnableIsNeverGated(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "enforcement.disable", "two_person")

	rec := az.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "false positives on the trading floor"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two_person disable = %d, want 202: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "enforcement.disable"); n != 0 {
		t.Fatalf("enforcement.disable rows = %d before approval, want 0", n)
	}
	id := decode(t, rec.Body)["approval_id"].(string)

	// Turning it back on is the recovery path and answers directly.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a", map[string]any{"disabled": false}); rec.Code != http.StatusOK {
		t.Errorf("enable in two_person mode = %d, want 200", rec.Code)
	}

	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "enforcement.disable"); n != 1 {
		t.Errorf("enforcement.disable rows = %d after approval, want 1", n)
	}
}

func TestSelfApprovalIsRefused(t *testing.T) {
	az := newAuthzFixture(t)
	before := eventDaysNow(t, az.fixture)
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, az.fixture)

	rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("requester approving own request = %d, want 403: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, az.fixture); got != before {
		t.Errorf("event_days = %v after a refused self-approval, want %v", got, before)
	}
	if n := az.countAudit(t, "change_approval.approve"); n != 0 {
		t.Errorf("approve audit rows = %d, want 0", n)
	}

	// Still pending, and a different person can approve it.
	list := decode(t, az.do(t, http.MethodGet, changeBackend+"?status=pending", "token-a").Body)
	if rows, _ := list["approvals"].([]any); len(rows) != 1 {
		t.Errorf("pending approvals = %v, want 1", rows)
	}
	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Errorf("approval by a different person = %d, want 200: %s", rec.Code, rec.Body)
	}
}

func TestAnExpiredRequestCannotBeApproved(t *testing.T) {
	az := newAuthzFixture(t)
	before := eventDaysNow(t, az.fixture)
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, az.fixture)

	// Age the request past its 24 h window. The service reads the stored
	// expires_at, so moving it is the same as time passing.
	if _, err := az.env.AdminConn(t).Exec(context.Background(),
		`update change_approvals set expires_at = now() - interval '1 hour' where id = $1`, id); err != nil {
		t.Fatalf("age the request: %v", err)
	}

	rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("approving an expired request = %d, want 409: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, az.fixture); got != before {
		t.Errorf("event_days = %v, want %v: an expired request must not apply", got, before)
	}
	if n := az.countAudit(t, "change_approval.expire"); n != 1 {
		t.Errorf("expire audit rows = %d, want 1", n)
	}
	list := decode(t, az.do(t, http.MethodGet, changeBackend+"?status=expired", "token-a").Body)
	if rows, _ := list["approvals"].([]any); len(rows) != 1 {
		t.Errorf("expired approvals = %v, want 1", rows)
	}
	// A second try finds it already decided.
	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusConflict {
		t.Errorf("second try = %d, want 409", rec.Code)
	}
}

func TestAnApprovalAuditEntryNamesBothRequesterAndApprover(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, az.fixture)

	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "checked with legal"}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body)
	}

	if n := az.countAudit(t, "change_approval.approve"); n != 1 {
		t.Fatalf("approve audit rows = %d, want exactly 1", n)
	}
	d := az.lastAuditDetail(t, "change_approval.approve")
	if d["requested_by"] != "admin@alpha.example" || d["approver"] != "owner@alpha.example" {
		t.Errorf("audit detail = %v, want requester admin@alpha.example and approver owner@alpha.example", d)
	}
	if d["requested_by_id"] == nil || d["approver_id"] == nil || d["requested_by_id"] == d["approver_id"] {
		t.Errorf("audit ids = %v / %v, want two different ids", d["requested_by_id"], d["approver_id"])
	}
	if h, _ := d["params_hash"].(string); h == "" {
		t.Errorf("audit detail has no params_hash: %v", d)
	}
	if n := az.countAudit(t, "change_approval.request"); n != 1 {
		t.Errorf("request audit rows = %d, want 1", n)
	}
}

func TestOnlyApproversConfigureAndDecide(t *testing.T) {
	az := newAuthzFixture(t)

	// Configuring: approval.configure (admin, owner), not analyst or auditor. Nothing
	// is gated here yet, so the admin is not lowering anything.
	for token, want := range map[string]int{
		"token-a-analyst": http.StatusForbidden,
		"token-a-auditor": http.StatusForbidden,
		"token-a":         http.StatusOK,
	} {
		rec := az.sendJSON(t, http.MethodPut, changeBackend+"/settings", token,
			map[string]any{"action": "retention.change", "mode": "direct"})
		if rec.Code != want {
			t.Errorf("%s configuring = %d, want %d", token, rec.Code, want)
		}
	}
	// A bad action or mode is refused, not stored.
	for _, body := range []map[string]any{
		{"action": "policy.delete", "mode": "two_person"},
		{"action": "retention.change", "mode": "whenever"},
	} {
		if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/settings", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("settings %v = %d, want 400", body, rec.Code)
		}
	}
	// Auditors may read the queue but not decide -- except an Owner/Admin
	// grant, which any other member may (round 4; role_grant_authority_test).
	if rec := az.do(t, http.MethodGet, changeBackend, "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor listing = %d, want 200", rec.Code)
	}
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, az.fixture)
	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-auditor", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor approving = %d, want 403", rec.Code)
	}
}

func TestAuditChainStillVerifiesAfterChangeApprovals(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")

	denied := requestRetentionChange(t, az.fixture)
	az.sendJSON(t, http.MethodPost, changeBackend+"/"+denied+"/deny", "token-a-owner", map[string]any{"note": "not now"})
	cancelled := requestRetentionChange(t, az.fixture)
	az.sendJSON(t, http.MethodPost, changeBackend+"/"+cancelled+"/cancel", "token-a", map[string]any{})
	approved := requestRetentionChange(t, az.fixture)
	az.sendJSON(t, http.MethodPost, changeBackend+"/"+approved+"/approve", "token-a", map[string]any{}) // refused: self
	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+approved+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body)
	}

	if _, err := az.env.DB.VerifyAuditChain(context.Background(), az.tenantA.ID); err != nil {
		t.Fatalf("audit chain does not verify: %v", err)
	}
}

// An analyst holds approval.decide (it is how they settle device and
// justification requests) but could not have made a retention or kill-switch
// change themselves, so they are not the second key on those. They may still
// deny.
func TestOnlySomeoneWhoCouldMakeTheChangeMayApproveIt(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, az.fixture)
	before := eventDaysNow(t, az.fixture)

	rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-analyst", map[string]any{"note": "fine by me"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an analyst approving a retention change = %d, want 403: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, az.fixture); got != before {
		t.Fatalf("event_days moved to %v on a refused approval", got)
	}
	if n := az.countAudit(t, "authz.denied"); n == 0 {
		t.Error("the refused approval was not audited")
	}

	// Still pending: the refusal did not consume the request.
	rec = az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "ok"})
	if rec.Code != http.StatusOK {
		t.Fatalf("the owner approving afterwards = %d: %s", rec.Code, rec.Body)
	}

	// A veto is not an act on the setting: an analyst may deny.
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	id2 := requestRetentionChange(t, az.fixture)
	rec = az.sendJSON(t, http.MethodPost, changeBackend+"/"+id2+"/deny", "token-a-analyst", map[string]any{"note": "not now"})
	if rec.Code != http.StatusOK {
		t.Errorf("an analyst denying = %d, want 200: %s", rec.Code, rec.Body)
	}
}

// An administrator whose change was waiting could switch the gate to direct,
// apply the change alone and switch it back. Putting a gate up is any
// administrator's call; taking it down is an owner's.
func TestOnlyAnOwnerSwitchesATwoPersonGateOff(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")

	rec := az.sendJSON(t, http.MethodPut, changeBackend+"/settings", "token-a",
		map[string]any{"action": "retention.change", "mode": "direct"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an admin lowering the gate = %d, want 403: %s", rec.Code, rec.Body)
	}
	settings := decode(t, az.do(t, http.MethodGet, changeBackend+"/settings", "token-a").Body)["settings"].(map[string]any)
	if settings["retention.change"] != "two_person" {
		t.Fatalf("the gate is %v after a refused lowering", settings["retention.change"])
	}

	// An owner may, saying why (H4: step-up and a reason, see
	// change_approval_lowering_test.go).
	rec = az.sendJSONWith(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": "retention.change", "mode": "direct"}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("an owner lowering the gate = %d: %s", rec.Code, rec.Body)
	}
	// And an administrator may put it back up.
	setChangeMode(t, az.fixture, "retention.change", "two_person")
}

// Approving a queued enforcement switch-off applies it, so it owes the same
// protection step-up the direct switch-off does. Without it, a second
// person's approval was the one way to turn enforcement off with no fresh
// factor and no reason on record.
func TestApprovingAnEnforcementDisableNeedsTheProtectionStepUp(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "enforcement.disable", "two_person")

	rec := az.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "false positives on the trading floor"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("two_person disable = %d, want 202: %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["approval_id"].(string)
	path := changeBackend + "/" + id + "/approve"

	// An owner signed in with no second factor proved: refused, nothing applied.
	plain := az.sessionFor(t, az.owner(t))
	rec = az.idReq(t, http.MethodPost, path, plain, map[string]any{}, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("approve without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "enforcement.disable"); n != 0 {
		t.Fatalf("enforcement.disable rows = %d after a refused approval, want 0", n)
	}

	// The same owner with a fresh factor and a reason: approved and applied.
	rec = az.idReq(t, http.MethodPost, path, az.ssoSession(t), map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve with step-up = %d %s, want 200", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "enforcement.disable"); n != 1 {
		t.Errorf("enforcement.disable rows = %d after the approval, want 1", n)
	}
}
