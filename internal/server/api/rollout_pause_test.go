package api_test

// Round 6 (fleet finding 25): a policy rollout can be paused and resumed,
// each with a required reason, audited and in the rollout history; Halt
// stays one-way (migration 0279).

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// rolloutMoves is the rollout history, newest first.
func (f *fixture) rolloutMoves(t *testing.T) []map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/rollouts/history?limit=20", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("history = %d %s", rec.Code, rec.Body)
	}
	raw, _ := decode(t, rec.Body)["moves"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, m := range raw {
		out = append(out, m.(map[string]any))
	}
	return out
}

func TestPausingAndResumingARollout(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	id := rolling[0]["id"].(string)
	base := "/api/v1/rollouts/" + id

	// Refusals before anything moves: a reason is required, and an auditor
	// may not pause or resume.
	if rec := f.postJSON(t, base+"/pause", "token-a", map[string]any{"reason": "   "}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "a reason is required to pause") {
		t.Fatalf("pause with no reason = %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, base+"/pause", "token-a-auditor", map[string]any{"reason": "looks odd"}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor pause = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, base+"/resume", "token-a", map[string]any{"reason": "not paused yet"}); rec.Code != http.StatusConflict {
		t.Fatalf("resume while rolling = %d %s, want 409", rec.Code, rec.Body)
	}

	// Pause.
	rec := f.postJSON(t, base+"/pause", "token-a", map[string]any{"reason": "Finance laptops slow after v1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["status"] != "paused" || got["ring_name"] != "pilot" {
		t.Errorf("pause answer = %v", got)
	}
	if rec := f.postJSON(t, base+"/pause", "token-a", map[string]any{"reason": "again"}); rec.Code != http.StatusConflict {
		t.Errorf("second pause = %d, want 409", rec.Code)
	}

	// The status page still lists it, as paused, with a paused assessment.
	rolling = f.rollingRollouts(t)
	if len(rolling) != 1 || rolling[0]["status"] != "paused" || rolling[0]["pause_reason"] != "Finance laptops slow after v1" {
		t.Fatalf("rolling while paused = %v", rolling)
	}
	if a, _ := rolling[0]["assessment"].(map[string]any); a == nil || a["paused"] != true || a["promote"] == true {
		t.Errorf("assessment while paused = %v", rolling[0]["assessment"])
	}

	// Promote, by one ring or through every ring, is refused with a clear
	// message while paused.
	rec = f.postJSON(t, base+"/promote", "token-a", map[string]any{"reason": "go on"})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "paused at the pilot ring; resume it before promoting it") {
		t.Errorf("promote while paused = %d %s, want 409 saying it is paused", rec.Code, rec.Body)
	}
	rec = f.postJSON(t, base+"/promote-all", "token-a", map[string]any{"reason": "go on"})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "paused") {
		t.Errorf("promote-all while paused = %d %s, want 409 saying it is paused", rec.Code, rec.Body)
	}

	// Resume: a reason is required too, and it continues at the same ring.
	if rec := f.postJSON(t, base+"/resume", "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("resume with no reason = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, base+"/resume", "token-a-auditor", map[string]any{"reason": "fine"}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor resume = %d, want 403", rec.Code)
	}
	rec = f.postJSON(t, base+"/resume", "token-a", map[string]any{"reason": "Vendor patch landed"})
	if rec.Code != http.StatusOK {
		t.Fatalf("resume = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["status"] != "rolling" || got["ring_name"] != "pilot" {
		t.Errorf("resume answer = %v", got)
	}
	rolling = f.rollingRollouts(t)
	if len(rolling) != 1 || rolling[0]["status"] != "rolling" || rolling[0]["ring"] != float64(store.RingInternal) {
		t.Fatalf("rolling after resume = %v", rolling)
	}
	if _, ok := rolling[0]["paused_at"]; ok {
		t.Errorf("paused_at is still set after resume: %v", rolling[0])
	}
	// And promoting works again.
	if rec := f.postJSON(t, base+"/promote", "token-a", map[string]any{"reason": "pilot clean"}); rec.Code != http.StatusOK {
		t.Errorf("promote after resume = %d %s", rec.Code, rec.Body)
	}

	// Audited, each with its reason.
	if d := f.lastAuditDetail(t, "rollout.pause"); d["reason"] != "Finance laptops slow after v1" || d["ring_name"] != "pilot" {
		t.Errorf("rollout.pause detail = %v", d)
	}
	if d := f.lastAuditDetail(t, "rollout.resume"); d["reason"] != "Vendor patch landed" || d["ring_name"] != "pilot" ||
		d["pause_reason"] != "Finance laptops slow after v1" {
		t.Errorf("rollout.resume detail = %v", d)
	}

	// In the move history, with who and why: promote, resume, pause, publish.
	moves := f.rolloutMoves(t)
	if len(moves) != 4 {
		t.Fatalf("moves = %v", moves)
	}
	promote, resume, pause := moves[0], moves[1], moves[2]
	if promote["kind"] != "promote" {
		t.Errorf("newest move = %v, want the promote", promote)
	}
	if resume["kind"] != "resume" || resume["note"] != "Vendor patch landed" || resume["actor_email"] != "admin@alpha.example" ||
		resume["automatic"] != false || resume["to_ring_name"] != "pilot" {
		t.Errorf("resume move = %v", resume)
	}
	if pause["kind"] != "pause" || pause["note"] != "Finance laptops slow after v1" || pause["actor_email"] != "admin@alpha.example" ||
		pause["automatic"] != false || pause["to_ring_name"] != "pilot" {
		t.Errorf("pause move = %v", pause)
	}

	// Another tenant cannot pause tenant A's rollout.
	if rec := f.postJSON(t, base+"/pause", "token-b", map[string]any{"reason": "nope"}); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B pausing A's rollout = %d, want 404", rec.Code)
	}
}

func TestAPausedRolloutCanBeHaltedAndAHaltCannotBeResumed(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	id := f.rollingRollouts(t)[0]["id"].(string)
	base := "/api/v1/rollouts/" + id

	if rec := f.postJSON(t, base+"/pause", "token-a", map[string]any{"reason": "checking"}); rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, base+"/halt", "token-a", map[string]any{"reason": "agents restarting"}); rec.Code != http.StatusOK {
		t.Fatalf("halt from paused = %d %s, want 200", rec.Code, rec.Body)
	}
	if got := f.rollingRollouts(t); len(got) != 0 {
		t.Errorf("a halted rollout is still listed as in progress: %v", got)
	}
	rec := f.postJSON(t, base+"/resume", "token-a", map[string]any{"reason": "changed my mind"})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "a halt cannot be resumed") {
		t.Errorf("resume a halted rollout = %d %s, want 409 saying a halt is one-way", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, base+"/pause", "token-a", map[string]any{"reason": "again"}); rec.Code != http.StatusNotFound {
		t.Errorf("pause a halted rollout = %d, want 404", rec.Code)
	}
	moves := f.rolloutMoves(t)
	if len(moves) < 2 || moves[0]["kind"] != "halt" || moves[0]["note"] != "agents restarting" || moves[1]["kind"] != "pause" {
		t.Errorf("moves = %v, want halt then pause", moves)
	}
}

// A publish to the same scope supersedes a paused rollout as it would a
// rolling one, so nothing is left paused behind a newer bundle.
func TestAPublishSupersedesAPausedRollout(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	id := f.rollingRollouts(t)[0]["id"].(string)
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/pause", "token-a", map[string]any{"reason": "checking"}); rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}
	f.policy(t, "Block print", true)
	f.publish(t, map[string]any{})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 || rolling[0]["id"] == id || rolling[0]["status"] != "rolling" {
		t.Fatalf("rolling after a publish over a paused rollout = %v", rolling)
	}
}

// Resuming is under the same second-person gate as promoting: in a
// workspace that approves widening past the pilot ring, resuming a rollout
// paused on the pilot ring waits for an approver. Pausing never does.
func TestResumingOnThePilotRingIsUnderTheWidenGate(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, store.ChangeActionBundlePublish, store.ChangeModeTwoPerson)
	if rec := az.sendJSONWith(t, http.MethodPut, changeBackend+"/policy", "token-a-owner",
		map[string]any{"publish_scope": "beyond_pilot"}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("owner = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/bundles/publish", "token-a",
		map[string]any{"allow_empty": true, "note": "pilot first"}); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	var rolloutID string
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `
		select id::text from policy_rollouts where tenant_id = $1 and status = 'rolling'`,
		az.tenantA.ID).Scan(&rolloutID); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/rollouts/" + rolloutID

	if rec := az.sendJSON(t, http.MethodPost, base+"/pause", "token-a", map[string]any{"reason": "pilot laptops slow"}); rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s, want 200 with no second person", rec.Code, rec.Body)
	}
	rec := az.sendJSON(t, http.MethodPost, base+"/resume", "token-a", map[string]any{"reason": "vendor fixed the driver"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("resume = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	var status string
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `select status from policy_rollouts where id = $1`, rolloutID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "paused" {
		t.Fatalf("status before approval = %s, want still paused", status)
	}
	approve(t, az.fixture, id, "token-a-owner")
	var ring int
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `select status, ring from policy_rollouts where id = $1`, rolloutID).Scan(&status, &ring); err != nil {
		t.Fatal(err)
	}
	if status != "rolling" || ring != store.RingInternal {
		t.Fatalf("after approval status=%s ring=%d, want rolling at the pilot ring", status, ring)
	}
	var note string
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `
		select note from rollout_moves where rollout_id = $1 and kind = 'resume'`, rolloutID).Scan(&note); err != nil {
		t.Fatalf("resume move: %v", err)
	}
	if note != "vendor fixed the driver" {
		t.Errorf("resume move note = %q, want the requester's reason", note)
	}
}
