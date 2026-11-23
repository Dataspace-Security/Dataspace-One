package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Phase 2 of the protection redesign through the HTTP surface: publish
// speeds, a second person for an emergency publish (or for every publish,
// when a tenant asks), and per-policy stages with their evidence.

func (f *fixture) rollingRollouts(t *testing.T) []map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/rollouts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollouts = %d %s", rec.Code, rec.Body)
	}
	raw, _ := decode(t, rec.Body)["rolling"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func (f *fixture) bundleCount(t *testing.T) int {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/bundles", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("bundles = %d %s", rec.Code, rec.Body)
	}
	raw, _ := decode(t, rec.Body)["bundles"].([]any)
	return len(raw)
}

func requestPublish(t *testing.T, f *fixture, body map[string]any) string {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("publish %v = %d, want 202: %s", body, rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	id, _ := got["approval_id"].(string)
	if id == "" || got["action"] != "bundle.publish" {
		t.Fatalf("202 body = %v", got)
	}
	return id
}

func TestAnEmergencyPublishWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	az.policy(t, "Block USB", true)

	id := requestPublish(t, az.fixture, map[string]any{"speed": "emergency", "note": "stop the payroll leak now"})
	if n := az.bundleCount(t); n != 0 {
		t.Fatalf("%d bundles before approval, want none", n)
	}

	// Not by the person who asked.
	if rec := az.postJSON(t, changeBackend+"/"+id+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("self-approval = %d, want 403", rec.Code)
	}
	rec := az.postJSON(t, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "agreed"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}

	rolling := az.rollingRollouts(t)
	if len(rolling) != 1 || rolling[0]["speed"] != "emergency" || rolling[0]["soak_seconds"] != float64(0) {
		t.Fatalf("rolling = %v, want one emergency rollout with no soak", rolling)
	}
	if n := az.countAudit(t, "bundle.publish"); n != 1 {
		t.Errorf("bundle.publish audit rows = %d, want 1", n)
	}
}

func TestAnEmergencyPublishNeedsAReason(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"speed": "emergency"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("emergency publish with no note = %d, want 400", rec.Code)
	}
}

// The approver approves the draft that was requested, not whatever is in
// the policies table by the time they click.
func TestAnApprovalIsRefusedWhenThePoliciesChangedSinceTheRequest(t *testing.T) {
	az := newAuthzFixture(t)
	id, _ := az.policy(t, "Block USB", true)
	approval := requestPublish(t, az.fixture, map[string]any{"speed": "emergency", "note": "stop the payroll leak now"})

	az.updatePolicy(t, id, "Block USB", "warn")

	rec := az.postJSON(t, changeBackend+"/"+approval+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("approve after a policy edit = %d, want 400: %s", rec.Code, rec.Body)
	}
	if n := az.bundleCount(t); n != 0 {
		t.Errorf("%d bundles published from a stale request", n)
	}
}

func TestATwoPersonTenantGatesEveryPublish(t *testing.T) {
	az := newAuthzFixture(t)
	az.policy(t, "Block USB", true)
	setChangeMode(t, az.fixture, "bundle.publish", "two_person")
	requestPublish(t, az.fixture, map[string]any{"note": "weekly policy refresh"})
	if n := az.bundleCount(t); n != 0 {
		t.Errorf("%d bundles published without the second person", n)
	}
}

func TestACautiousRolloutDoesNotWidenOnItsOwn(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"speed": "cautious", "note": "slowly"})

	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 || rolling[0]["speed"] != "cautious" || rolling[0]["auto_promote"] != false {
		t.Fatalf("rolling = %v, want one cautious rollout that is not auto-promoted", rolling)
	}
}

func TestAnUnknownSpeedIsRefused(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"speed": "ludicrous"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown speed = %d, want 400", rec.Code)
	}
}

// --- Policy stages ---------------------------------------------------------

func TestAPolicyMovesThroughStagesAndEachMoveIsAPendingChange(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"note": "first"})

	stage := func(token, to string) int {
		t.Helper()
		return f.postJSON(t, "/api/v1/policies/"+id+"/stage", token, map[string]any{"stage": to, "note": "trial first"}).Code
	}
	if code := stage("token-a-analyst", "simulate"); code != http.StatusForbidden {
		t.Errorf("analyst stage change = %d, want 403", code)
	}
	if code := stage("token-a", "maybe"); code != http.StatusBadRequest {
		t.Errorf("unknown stage = %d, want 400", code)
	}
	if code := stage("token-a", "notify"); code != http.StatusOK {
		t.Fatalf("move to notify = %d", code)
	}

	// The move reaches devices with the next publish, so until then it is
	// an unpublished change to that policy.
	body := f.pending(t, "token-a", "")
	if st := policyStateOf(body, id); st["state"] != "changed" {
		t.Errorf("policy state after a stage change = %v, want changed", st)
	}

	// Compiled as a warning that remembers it would block.
	published := f.publish(t, map[string]any{"note": "notify first"})
	rec := f.do(t, http.MethodGet, "/api/v1/bundles/compare?from=1&to="+jsonNumber(published["version"]), "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("compare = %d %s", rec.Code, rec.Body)
	}
	var cmp struct {
		Changes []struct {
			ID    string          `json:"id"`
			After json.RawMessage `json:"after"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cmp); err != nil {
		t.Fatal(err)
	}
	var rule struct {
		Stage    string `json:"stage"`
		Intended string `json:"intended_verdict"`
		Action   struct {
			Verdict string `json:"verdict"`
		} `json:"action"`
	}
	for _, c := range cmp.Changes {
		if c.ID == id {
			_ = json.Unmarshal(c.After, &rule)
		}
	}
	if rule.Stage != "notify" || rule.Intended != "block" || rule.Action.Verdict != "warn" {
		t.Errorf("compiled policy = %+v, want stage notify, verdict warn, intended block", rule)
	}

	// The evidence read reports the stage.
	rec = f.do(t, http.MethodGet, "/api/v1/policies/evidence", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence = %d %s", rec.Code, rec.Body)
	}
	found := false
	for _, e := range decode(t, rec.Body)["policies"].([]any) {
		e := e.(map[string]any)
		if e["policy_id"] == id {
			found = true
			if e["stage"] != "notify" || e["live_since"] == nil {
				t.Errorf("evidence = %v, want stage notify and live since the publish", e)
			}
		}
	}
	if !found {
		t.Error("the policy is missing from the evidence read")
	}
	if n := f.countAudit(t, "policy.stage"); n != 1 {
		t.Errorf("policy.stage audit rows = %d, want 1", n)
	}
}

func jsonNumber(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A restore publishes too, so a tenant that put publishing behind a second
// person gets the same rule; the approval restores the version as requested.
func TestATwoPersonTenantGatesARestoreButNotARollback(t *testing.T) {
	az := newAuthzFixture(t)
	az.policy(t, "Block USB", true)
	az.publish(t, map[string]any{"note": "first"})
	az.publish(t, map[string]any{"note": "second"})
	setChangeMode(t, az.fixture, "bundle.publish", "two_person")

	rec := az.postJSON(t, "/api/v1/bundles/1/restore", "token-a", map[string]any{"note": "go back to the first bundle"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("restore in two_person = %d, want 202: %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["approval_id"].(string)
	if n := az.bundleCount(t); n != 2 {
		t.Fatalf("%d bundles before approval, want 2", n)
	}
	rec = az.postJSON(t, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if n := az.bundleCount(t); n != 3 {
		t.Errorf("%d bundles after approval, want the restore as a third", n)
	}
	if n := az.countAudit(t, "bundle.restore"); n != 1 {
		t.Errorf("bundle.restore audit rows = %d, want 1", n)
	}

	// A rollback is the way out of trouble and is never made to wait.
	rolling := az.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	rec = az.postJSON(t, "/api/v1/rollouts/"+rolling[0]["id"].(string)+"/rollback", "token-a",
		map[string]any{"note": "the restore misbehaves"})
	if rec.Code != http.StatusCreated {
		t.Errorf("rollback in two_person = %d, want 201 applied at once: %s", rec.Code, rec.Body)
	}
}
