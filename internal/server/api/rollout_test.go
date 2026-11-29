package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// sendJSONWith is sendJSON with extra headers (X-Step-Up-Reason, say).
func (f *fixture) sendJSONWith(t *testing.T, method, path, token string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// sendJSON issues a request with a body and an arbitrary method, which the
// rollout surface needs for PUT.
func (f *fixture) sendJSON(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// --- The kill switch ------------------------------------------------------

// TestKillSwitchNeedsAdminAndAReason. It is a two-field endpoint, and both
// guards on it matter: an analyst cannot disarm a fleet, and nobody disarms one
// anonymously.
func TestKillSwitchNeedsAdminAndAReason(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "",
		map[string]any{"disabled": true, "reason": "x"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT = %d, want 401", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a-analyst",
		map[string]any{"disabled": true, "reason": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true}); rec.Code != http.StatusBadRequest {
		t.Errorf("disabling with no reason = %d, want 400", rec.Code)
	}
}

// TestKillSwitchRoundTrips through the API the console actually calls.
func TestKillSwitchRoundTrips(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "quarter-end payroll"})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["disabled"] != true {
		t.Errorf("response says disabled=%v", body["disabled"])
	}
	if body["reason"] != "quarter-end payroll" {
		t.Errorf("reason = %v, want it echoed back", body["reason"])
	}

	// An analyst may read it. Someone investigating needs to know enforcement
	// is off even though they cannot change it.
	rec = f.do(t, http.MethodGet, "/api/v1/enforcement", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("analyst GET = %d", rec.Code)
	}
	if decode(t, rec.Body)["disabled"] != true {
		t.Error("the switch did not read back as thrown")
	}

	// And it does not reach the other tenant.
	rec = f.do(t, http.MethodGet, "/api/v1/enforcement", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B GET = %d", rec.Code)
	}
	if decode(t, rec.Body)["disabled"] != false {
		t.Error("one tenant's kill switch disabled another tenant's enforcement")
	}

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("re-enable = %d, body %s", rec.Code, rec.Body)
	}
}

// TestKillSwitchIsAudited. Turning enforcement off is the single most
// consequential thing an admin can do, and it has to be answerable afterwards.
func TestKillSwitchIsAudited(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "agents crashing"}); rec.Code != http.StatusOK {
		t.Fatalf("disable = %d", rec.Code)
	}

	conn := f.env.AdminConn(t)
	var actor, detail string
	if err := conn.QueryRow(context.Background(), `
		select actor_email, detail from audit_log
		where tenant_id = $1 and action = 'enforcement.disable'`,
		f.tenantA.ID).Scan(&actor, &detail); err != nil {
		t.Fatalf("disabling enforcement left no audit entry: %v", err)
	}
	if actor != "admin@alpha.example" {
		t.Errorf("audit records actor %q", actor)
	}
	if !strings.Contains(detail, "agents crashing") {
		t.Errorf("audit detail %q does not carry the reason", detail)
	}
}

// --- Rollout status and promotion ----------------------------------------

// TestRolloutStatusReportsEveryRing so the console can distinguish "the canary
// is healthy" from "the canary is empty".
func TestRolloutStatusReportsEveryRing(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/rollouts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)

	rings, ok := body["rings"].([]any)
	if !ok || len(rings) != store.MaxRing+1 {
		t.Fatalf("rings = %v, want %d entries", body["rings"], store.MaxRing+1)
	}
	first, _ := rings[0].(map[string]any)
	if first["name"] != "pilot" {
		t.Errorf("ring 0 is named %v, want a name an operator can read", first["name"])
	}
	if body["active"] != nil {
		t.Errorf("a tenant that has published nothing has an active rollout: %v", body["active"])
	}
	// The kill switch travels with it, so an incident needs one request.
	if _, ok := body["enforcement"].(map[string]any); !ok {
		t.Errorf("rollout status did not carry the enforcement state")
	}
}

// TestPromoteAndHaltRequireAdmin. Both change what a fleet enforces.
func TestPromoteAndHaltRequireAdmin(t *testing.T) {
	f := newFixture(t)
	id := store.NewID().String()

	for _, path := range []string{
		"/api/v1/rollouts/" + id + "/promote",
		"/api/v1/rollouts/" + id + "/halt",
	} {
		if rec := f.postJSON(t, path, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous POST %s = %d, want 401", path, rec.Code)
		}
		if rec := f.postJSON(t, path, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
			t.Errorf("analyst POST %s = %d, want 403", path, rec.Code)
		}
	}
}

// TestAGroupRolloutIsPromotableWhileTheTenantWideOneRolls. Each scope rolls
// on its own. The status read lists both, and Promote finds a rollout by its
// id rather than by being the newest one rolling -- which, with versions
// numbered tenant-wide, made whichever scope published last the only one
// that could be promoted.
func TestAGroupRolloutIsPromotableWhileTheTenantWideOneRolls(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	group := createGroup(t, f, "token-a", "branch-laptops")
	groupID := group["ID"].(string)

	f.publish(t, map[string]any{"device_group_id": groupID, "note": "branch first"})
	f.publish(t, map[string]any{"note": "then everyone"})

	rec := f.do(t, http.MethodGet, "/api/v1/rollouts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	rolling, _ := body["rolling"].([]any)
	if len(rolling) != 2 {
		t.Fatalf("rolling = %v, want the group's rollout and the tenant-wide one", body["rolling"])
	}
	var groupRollout map[string]any
	for _, r := range rolling {
		r := r.(map[string]any)
		if r["device_group_id"] == groupID {
			groupRollout = r
		}
		if r["assessment"] == nil {
			t.Errorf("rollout %v has no assessment", r["id"])
		}
	}
	if groupRollout == nil {
		t.Fatalf("no rolling entry for the group: %v", rolling)
	}
	active := body["active"].(map[string]any)
	if active["device_group_id"] != nil {
		t.Errorf("active = %v, want the newest (tenant-wide) rollout kept for older clients", active)
	}

	rec = f.postJSON(t, "/api/v1/rollouts/"+groupRollout["id"].(string)+"/promote", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote the group's rollout = %d %s", rec.Code, rec.Body)
	}
}

// TestHaltingAnUnknownRolloutIs404, rather than a 500 or a silent success.
func TestHaltingAnUnknownRolloutIs404(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/rollouts/"+store.NewID().String()+"/halt", "token-a",
		map[string]any{"reason": "no such thing"})
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// --- Ring pinning ---------------------------------------------------------

// TestPinningADeviceRing is how the pilot group gets its members.
func TestPinningADeviceRing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}
	target := devices[0]

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+target.ID.String()+"/ring", "token-a",
		map[string]any{"ring": store.RingInternal})
	if rec.Code != http.StatusOK {
		t.Fatalf("pin = %d, body %s", rec.Code, rec.Body)
	}

	ring, err := f.env.DB.DeviceRing(ctx, f.tenantA.ID, target.ID)
	if err != nil {
		t.Fatalf("read ring: %v", err)
	}
	if ring != store.RingInternal {
		t.Errorf("ring = %d, want %d", ring, store.RingInternal)
	}

	// Another tenant's admin cannot reach into this fleet. RLS hides the row,
	// so the update touches nothing and the answer is 404, not 403 -- there is
	// no such device as far as tenant B is concerned.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+target.ID.String()+"/ring", "token-b",
		map[string]any{"ring": store.RingGeneral})
	if rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant pin = %d, want 404", rec.Code)
	}
	if ring, _ := f.env.DB.DeviceRing(ctx, f.tenantA.ID, target.ID); ring != store.RingInternal {
		t.Errorf("another tenant moved this device to ring %d", ring)
	}
}

// TestPinningRejectsAnOutOfRangeRing rather than storing something the
// promoter would never advance past.
func TestPinningRejectsAnOutOfRangeRing(t *testing.T) {
	f := newFixture(t)

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+devices[0].ID.String()+"/ring", "token-a",
		map[string]any{"ring": 9})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// The kill switch's reason is what the next person on the incident reads to
// learn why blocking stopped. Spaces are not a reason.
func TestDisablingEnforcementWithABlankReasonIsRefused(t *testing.T) {
	f := newFixture(t)
	for _, reason := range []string{"", "   ", "\t\n"} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
			map[string]any{"disabled": true, "reason": reason})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("reason %q: status = %d, want 400 (body %s)", reason, rec.Code, rec.Body)
		}
	}
}

// --- Promotion windows -----------------------------------------------------

func TestThePromotionWindowIsReadByAllAndSetByAdmins(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/rollouts/window", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("analyst read = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["enabled"] != false || body["open_now"] != true {
		t.Errorf("default window = %v, want disabled and open", body)
	}

	want := map[string]any{"enabled": true, "start_minute": 600, "end_minute": 960, "days": 31, "timezone": "Asia/Kolkata"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/window", "token-a-analyst", want); rec.Code != http.StatusForbidden {
		t.Errorf("analyst set = %d, want 403", rec.Code)
	}
	bad := map[string]any{"enabled": true, "start_minute": 900, "end_minute": 600, "days": 31, "timezone": "UTC"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/window", "token-a", bad); rec.Code != http.StatusBadRequest {
		t.Errorf("inverted window = %d, want 400", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/window", "token-a", want)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin set = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["timezone"] != "Asia/Kolkata" || body["enabled"] != true {
		t.Errorf("saved window = %v", body)
	}
	if n := f.countAudit(t, "rollout.window"); n != 1 {
		t.Errorf("rollout.window audit rows = %d, want 1", n)
	}
	// Tenant-scoped.
	other := decode(t, f.do(t, http.MethodGet, "/api/v1/rollouts/window", "token-b").Body)
	if other["enabled"] != false {
		t.Errorf("another tenant sees the window: %v", other)
	}
}

// Someone promoting by hand outside the window is the person watching; a
// freeze needs them to say they mean it.
func TestPromotingByHandOutsideTheWindowAndDuringAFreeze(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"note": "first"})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	id := rolling[0]["id"].(string)

	today := (int(time.Now().UTC().Weekday()) + 6) % 7
	closed := map[string]any{"enabled": true, "start_minute": 600, "end_minute": 960,
		"days": 0b1111111 &^ (1 << today), "timezone": "UTC"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/window", "token-a", closed); rec.Code != http.StatusOK {
		t.Fatalf("set window = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("promote outside the window = %d %s", rec.Code, rec.Body)
	}

	freeze := map[string]any{"enabled": false, "start_minute": 600, "end_minute": 960, "days": 31,
		"timezone": "UTC", "freeze_until": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"freeze_reason": "quarter-end close"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/window", "token-a", freeze); rec.Code != http.StatusOK {
		t.Fatalf("set freeze = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("promote during a freeze = %d, want 409 without force", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a", map[string]any{"force": true}); rec.Code != http.StatusOK {
		t.Errorf("forced promote during a freeze = %d %s", rec.Code, rec.Body)
	}
}

// A soaked ring with fewer than two reporting devices does not widen on its
// own; the console's "Promote now" is how it moves. That promote needs
// rollout.manage (403 without it), needs no force flag, and is audited as
// rollout.promote with awaiting_devices recorded.
func TestPromotingARingWaitingForReportingDevices(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"note": "first"})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	id := rolling[0]["id"].(string)

	// Serve the pilot ring's soak.
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update policy_rollouts set ring_entered_at = now() - interval '1 hour' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	rolling = f.rollingRollouts(t)
	a, _ := rolling[0]["assessment"].(map[string]any)
	if a == nil || a["awaiting_devices"] != true || a["promote"] != false || a["soaked"] != true {
		t.Fatalf("assessment = %v, want a soaked ring waiting for reporting devices", a)
	}

	// The console shows "Promote now" only to a caller holding the permission.
	for token, want := range map[string]bool{"token-a": true, "token-a-analyst": false} {
		rec := f.do(t, http.MethodGet, "/api/v1/rollouts", token)
		if got := decode(t, rec.Body)["can_promote"]; got != want {
			t.Errorf("%s: can_promote = %v, want %v", token, got, want)
		}
	}

	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst promote = %d, want 403", rec.Code)
	}
	if n := f.countAudit(t, "rollout.promote"); n != 0 {
		t.Fatalf("a refused promote left %d audit rows", n)
	}

	// A reason longer than the limit is refused before anything moves.
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a",
		map[string]any{"reason": strings.Repeat("x", 501)}); rec.Code != http.StatusBadRequest {
		t.Fatalf("over-long reason = %d, want 400", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a",
		map[string]any{"reason": "  The pilot machines are on leave; QA signed off v1 by hand.  "})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin promote = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["ring"] != float64(store.RingCanary) {
		t.Errorf("promoted to %v, want the canary ring", body["ring"])
	}
	if n := f.countAudit(t, "rollout.promote"); n != 1 {
		t.Fatalf("rollout.promote audit rows = %d, want 1", n)
	}
	detail := f.lastAuditDetail(t, "rollout.promote")
	if detail["awaiting_devices"] != true || detail["forced"] != false ||
		detail["from_ring"] != float64(store.RingInternal) || detail["to_ring"] != float64(store.RingCanary) {
		t.Errorf("audit detail = %v", detail)
	}
	// FL-5: the person's reason is on the audit row, trimmed.
	if detail["reason"] != "The pilot machines are on leave; QA signed off v1 by hand." {
		t.Errorf("audit reason = %v", detail["reason"])
	}
}

// The agent-update promote is gated on the same permission.
func TestPromotingAnAgentUpdateNeedsRolloutManage(t *testing.T) {
	f := newFixture(t)
	path := "/api/v1/agent-update/" + store.NewID().String() + "/promote"
	if rec := f.postJSON(t, path, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst POST %s = %d, want 403", path, rec.Code)
	}
}

// Promote through every remaining ring: the promote's permission
// (rollout.manage; 403 and no audit row without it), refused at the pilot
// ring, and audited as rollout.promote_all with the rings it passed.
func TestPromotingARolloutThroughEveryRemainingRing(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"note": "first"})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	id := rolling[0]["id"].(string)
	path := "/api/v1/rollouts/" + id + "/promote-all"

	if rec := f.postJSON(t, path, "token-a", nil); rec.Code != http.StatusConflict {
		t.Fatalf("promote-all at the pilot ring = %d %s, want 409", rec.Code, rec.Body)
	}
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update policy_rollouts set ring = $2 where id = $1`, id, store.RingCanary); err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, path, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst promote-all = %d, want 403", rec.Code)
	}
	if n := f.countAudit(t, "rollout.promote_all"); n != 0 {
		t.Fatalf("a refused promote-all left %d audit rows", n)
	}
	rec := f.postJSON(t, path, "token-a", map[string]any{"reason": "Canary clean for a day"})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin promote-all = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["ring"] != float64(store.MaxRing) || body["stopped"] != false {
		t.Errorf("promote-all answered %v, want the general ring", body)
	}
	if n := f.countAudit(t, "rollout.promote_all"); n != 1 {
		t.Fatalf("rollout.promote_all audit rows = %d, want 1", n)
	}
	detail := f.lastAuditDetail(t, "rollout.promote_all")
	if detail["from_ring"] != float64(store.RingCanary) || detail["to_ring"] != float64(store.MaxRing) ||
		detail["reason"] != "Canary clean for a day" {
		t.Errorf("audit detail = %v", detail)
	}
}

// The agent-update promote through every ring is gated on the same permission.
func TestPromotingAnAgentUpdateThroughEveryRingNeedsRolloutManage(t *testing.T) {
	f := newFixture(t)
	path := "/api/v1/agent-update/" + store.NewID().String() + "/promote-all"
	if rec := f.postJSON(t, path, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst POST %s = %d, want 403", path, rec.Code)
	}
}

// The rollout-supersede regression, through the API: a bundle at the broad
// ring is not reported "superseded" by a newer one that only entered the
// pilot ring, nor after that newer one is rolled back. It reads "stopped":
// it no longer widens, and the rings it reached keep it.
func TestABroadBundleIsNotSupersededByAPilotOnlyOrRolledBackBundle(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	first := f.publish(t, map[string]any{"note": "first"})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	firstID := rolling[0]["id"].(string)
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update policy_rollouts set ring = $2 where id = $1`, firstID, store.RingBroad); err != nil {
		t.Fatal(err)
	}
	f.publish(t, map[string]any{"note": "second"})

	statusOf := func(id string) string {
		t.Helper()
		body := decode(t, f.do(t, http.MethodGet, "/api/v1/rollouts", "token-a").Body)
		for _, r := range body["recent"].([]any) {
			r := r.(map[string]any)
			if r["id"] == id {
				return r["status"].(string)
			}
		}
		t.Fatalf("rollout %s not in recent", id)
		return ""
	}
	if got := statusOf(firstID); got != store.RolloutStatusStopped {
		t.Errorf("v%v at broad reads %q while the newer bundle is at the pilot ring, want %q",
			first["version"], got, store.RolloutStatusStopped)
	}

	second := f.rollingRollouts(t)[0]["id"].(string)
	rec := f.postJSON(t, "/api/v1/rollouts/"+second+"/rollback", "token-a", map[string]any{"note": "agents restarting"})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d %s", rec.Code, rec.Body)
	}
	if got := statusOf(second); got != "rolled_back" {
		t.Errorf("the rolled-back bundle reads %q", got)
	}
	if got := statusOf(firstID); got != store.RolloutStatusStopped {
		t.Errorf("v%v at broad reads %q after the newer bundle was rolled back, want %q",
			first["version"], got, store.RolloutStatusStopped)
	}
}
