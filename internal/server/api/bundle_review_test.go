package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The publish review: what is live, what is not yet, comparing versions, and
// putting an earlier version back. Enabling or editing a policy changes
// nothing on an endpoint until a publish, so the console has to be able to say
// exactly what a publish would change -- and a restore must never hand agents
// a version number they would refuse.

func (f *fixture) pending(t *testing.T, token, query string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/bundles/pending"+query, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("pending = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func changesOf(body map[string]any) []map[string]any {
	raw, _ := body["changes"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, c := range raw {
		out = append(out, c.(map[string]any))
	}
	return out
}

// changeFor finds the one change naming id, failing when there is not exactly one.
func changeFor(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, c := range changesOf(body) {
		if c["id"] == id {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("changes naming %s = %v, want exactly one (all: %v)", id, found, body["changes"])
	}
	return found[0]
}

func policyStateOf(body map[string]any, id string) map[string]any {
	all, _ := body["policies"].(map[string]any)
	st, _ := all[id].(map[string]any)
	return st
}

func scopePending(body map[string]any) any {
	scope, _ := body["scope"].(map[string]any)
	return scope["pending"]
}

func (f *fixture) publish(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func (f *fixture) updatePolicy(t *testing.T, id, name, verdict string) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+id, "token-a", map[string]any{
		"name": name, "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": verdict},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update policy = %d %s", rec.Code, rec.Body)
	}
}

func TestPendingCountsPoliciesAndClassifiersUntilPublished(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)

	body := f.pending(t, "token-a", "")
	if body["can_publish"] != true {
		t.Errorf("an admin should be told they can publish: %v", body["can_publish"])
	}
	if scope := body["scope"].(map[string]any); scope["live"] != nil || scope["name"] != "All devices" {
		t.Errorf("nothing is published yet, scope = %v", scope)
	}
	if c := changeFor(t, body, id); c["change"] != "added" || c["kind"] != "policy" {
		t.Errorf("a new enabled policy should be pending as added: %v", c)
	}
	if st := policyStateOf(body, id); st["state"] != "unpublished" {
		t.Errorf("policy state = %v, want unpublished", st)
	}

	// A classifier is pending too: saving a detector changes nothing on an
	// endpoint until a publish carries it.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/detectors/custom", "token-a", falconDetector()); rec.Code != http.StatusOK {
		t.Fatalf("detector = %d %s", rec.Code, rec.Body)
	}
	body = f.pending(t, "token-a", "")
	if scopePending(body) != float64(2) {
		t.Errorf("pending = %v, want 2 (the policy and the detector): %v", scopePending(body), body["changes"])
	}
	if c := changeFor(t, body, "custom_project_falcon"); c["kind"] != "detector" || c["change"] != "added" {
		t.Errorf("detector change = %v", c)
	}

	published := f.publish(t, map[string]any{"note": "first rules for the pilot"})
	body = f.pending(t, "token-a", "")
	if scopePending(body) != float64(0) || len(changesOf(body)) != 0 {
		t.Errorf("after publishing, pending = %v, changes = %v", scopePending(body), body["changes"])
	}
	st := policyStateOf(body, id)
	if st["state"] != "live" || st["live_version"] != published["version"] {
		t.Errorf("policy state = %v, want live in v%v", st, published["version"])
	}
	live := body["scope"].(map[string]any)["live"].(map[string]any)
	if live["note"] != "first rules for the pilot" || live["published_by"] != "admin@alpha.example" {
		t.Errorf("live bundle = %v, want the note and the publisher", live)
	}

	// Editing the rule: changed, with both forms for the reviewer's diff.
	f.updatePolicy(t, id, "Block USB", "log")
	body = f.pending(t, "token-a", "")
	c := changeFor(t, body, id)
	if c["change"] != "changed" || c["before"] == nil || c["after"] == nil {
		t.Errorf("an edited rule should be changed with before and after: %v", c)
	}
	if c["from_version"] != float64(1) || c["to_version"] != float64(2) {
		t.Errorf("versions = %v -> %v, want 1 -> 2", c["from_version"], c["to_version"])
	}
	if st := policyStateOf(body, id); st["state"] != "changed" || st["in_bundle"] != float64(1) {
		t.Errorf("policy state = %v, want changed, v1 in the bundle", st)
	}

	// A rename is a change too, with no new version: name lives on the row
	// and is compiled into the bundle all the same.
	f.publish(t, map[string]any{"note": "warn instead"})
	f.updatePolicyMeta(t, id, map[string]any{"name": "Block removable media"})
	if c := changeFor(t, f.pending(t, "token-a", ""), id); c["change"] != "changed" {
		t.Errorf("a rename should be pending: %v", c)
	}
	f.publish(t, map[string]any{"note": "rename"})

	// Disabled: still live until the next publish.
	if rec := f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a"); rec.StatusCode != http.StatusOK {
		t.Fatalf("disable = %d", rec.StatusCode)
	}
	body = f.pending(t, "token-a", "")
	if c := changeFor(t, body, id); c["change"] != "disabled" {
		t.Errorf("change = %v, want disabled", c)
	}
	if st := policyStateOf(body, id); st["state"] != "disabled_pending" {
		t.Errorf("policy state = %v, want disabled_pending", st)
	}

	// Deleted: the same removal, named for what it was.
	if rec := f.do(t, http.MethodDelete, "/api/v1/policies/"+id, "token-a"); rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if c := changeFor(t, f.pending(t, "token-a", ""), id); c["change"] != "deleted" {
		t.Errorf("change = %v, want deleted", c)
	}
}

func (f *fixture) updatePolicyMeta(t *testing.T, id string, patch map[string]any) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	cur := decode(t, rec.Body)
	body := map[string]any{
		"name": cur["Name"], "severity": cur["Severity"], "eval_order": cur["EvalOrder"],
		"enabled": cur["Enabled"], "document": cur["document"],
	}
	for k, v := range patch {
		body[k] = v
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+id, "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
}

func TestAPolicyTurnedBackOnIsEnabledNotAdded(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", false)
	other, _ := f.policy(t, "Something live", true)
	_ = other
	f.publish(t, map[string]any{})

	if rec := f.setEnabled(t, id, map[string]any{"enabled": true}, "token-a"); rec.StatusCode != http.StatusOK {
		t.Fatalf("enable = %d", rec.StatusCode)
	}
	if c := changeFor(t, f.pending(t, "token-a", ""), id); c["change"] != "enabled" {
		t.Errorf("change = %v, want enabled: the policy existed when the live bundle was cut", c)
	}
}

func TestPendingIsReadableByEveryRoleButOnlyPublishersMayPublish(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		body := f.pending(t, token, "")
		if body["can_publish"] != false {
			t.Errorf("%s: can_publish = %v, want false", token, body["can_publish"])
		}
		if scopePending(body) != float64(1) {
			t.Errorf("%s: pending = %v", token, scopePending(body))
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/pending", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous pending = %d, want 401", rec.Code)
	}
}

func TestPendingIsPerScope(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	group := createGroup(t, f, "token-a", "branch-laptops")
	groupID := group["ID"].(string)

	f.publish(t, map[string]any{"device_group_id": groupID, "note": "branch first"})

	// The group's own scope is up to date; the tenant-wide one has nothing.
	body := f.pending(t, "token-a", "?device_group_id="+groupID)
	scope := body["scope"].(map[string]any)
	if scope["name"] != "branch-laptops" || scope["pending"] != float64(0) || scope["inherited"] == true {
		t.Errorf("group scope = %v", scope)
	}
	scopes := body["scopes"].([]any)
	if len(scopes) != 2 {
		t.Fatalf("scopes = %v, want all devices and the group", scopes)
	}
	tenant := scopes[0].(map[string]any)
	if tenant["name"] != "All devices" || tenant["pending"] != float64(1) || tenant["live"] != nil {
		t.Errorf("tenant scope = %v", tenant)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/pending?device_group_id=not-a-uuid", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed group = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/pending?device_group_id=00000000-0000-0000-0000-000000000001", "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown group = %d", rec.Code)
	}
	// Another tenant's group is unknown here.
	other := createGroup(t, f, "token-b", "beta-group")
	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/pending?device_group_id="+other["ID"].(string), "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant's group = %d, want 404", rec.Code)
	}
}

// A group published to on its own runs that bundle and never the tenant-wide
// one, so a tenant-wide publish does not reach it. The review and the group
// list both name such a group, with its version, so the console can say so.
func TestPendingAndGroupsListGroupsWithTheirOwnBundle(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	pinned := createGroup(t, f, "token-a", "branch-laptops")
	pinnedID := pinned["ID"].(string)
	plain := createGroup(t, f, "token-a", "head-office")
	plainID := plain["ID"].(string)

	body := f.pending(t, "token-a", "")
	if own, _ := body["own_bundle_groups"].([]any); own == nil || len(own) != 0 {
		t.Fatalf("before any group publish, own_bundle_groups = %v, want an empty list", body["own_bundle_groups"])
	}

	published := f.publish(t, map[string]any{"device_group_id": pinnedID, "note": "branch first"})
	f.publish(t, map[string]any{"note": "everyone"})

	body = f.pending(t, "token-a", "")
	own, _ := body["own_bundle_groups"].([]any)
	if len(own) != 1 {
		t.Fatalf("own_bundle_groups = %v, want only branch-laptops", body["own_bundle_groups"])
	}
	g := own[0].(map[string]any)
	if g["device_group_id"] != pinnedID || g["name"] != "branch-laptops" || g["version"] != published["version"] {
		t.Errorf("own bundle group = %v, want branch-laptops at v%v", g, published["version"])
	}

	rec := f.do(t, http.MethodGet, "/api/v1/device-groups", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("device groups = %d %s", rec.Code, rec.Body)
	}
	listed := map[string]map[string]any{}
	for _, raw := range decode(t, rec.Body)["groups"].([]any) {
		grp := raw.(map[string]any)
		listed[grp["ID"].(string)] = grp
	}
	if v := listed[pinnedID]["own_bundle_version"]; v != published["version"] {
		t.Errorf("branch-laptops own_bundle_version = %v, want %v", v, published["version"])
	}
	if v, ok := listed[plainID]["own_bundle_version"]; ok {
		t.Errorf("head-office has no bundle of its own, own_bundle_version = %v", v)
	}
	if listed[plainID]["Name"] != "head-office" {
		t.Errorf("the group's own fields should still be listed: %v", listed[plainID])
	}

	// Another tenant's group bundles are not listed here.
	other := createGroup(t, f, "token-b", "beta-group")
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-b",
		map[string]any{"device_group_id": other["ID"], "allow_empty": true}); rec.Code != http.StatusCreated {
		t.Fatalf("tenant B group publish = %d %s", rec.Code, rec.Body)
	}
	if own, _ := f.pending(t, "token-a", "")["own_bundle_groups"].([]any); len(own) != 1 {
		t.Errorf("tenant A sees %v, want only its own group", own)
	}
}

func TestPublishRecordsTheNoteInTheAuditEntry(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)

	f.publish(t, map[string]any{"note": "  quarterly review  "})
	if detail := f.lastAuditDetail(t, "bundle.publish"); detail["note"] != "quarterly review" {
		t.Errorf("audit note = %v", detail["note"])
	}

	// Optional in the API: automation that never sent one keeps working.
	f.publish(t, map[string]any{})
	if detail := f.lastAuditDetail(t, "bundle.publish"); detail["note"] != nil {
		t.Errorf("a publish without a note recorded %v", detail["note"])
	}

	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"note": strings.Repeat("x", 2001)})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("an over-long note = %d, want 400", rec.Code)
	}
}

func TestPublishingOverARollingBundleSaysItSupersededIt(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	first := f.publish(t, map[string]any{"note": "one"})
	second := f.publish(t, map[string]any{"note": "two"})
	if second["superseded"] != first["version"] {
		t.Errorf("superseded = %v, want v%v", second["superseded"], first["version"])
	}
	if detail := f.lastAuditDetail(t, "bundle.publish"); detail["superseded_version"] != first["version"] {
		t.Errorf("audit = %v", detail)
	}
}

func TestRestoreRepublishesAnOldVersionAsANewOne(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	v1 := f.publish(t, map[string]any{"note": "block"})["version"].(float64)
	f.updatePolicy(t, id, "Block USB", "log")
	v2 := f.publish(t, map[string]any{"note": "warn"})["version"].(float64)

	path := fmt.Sprintf("/api/v1/bundles/%d/restore", int64(v1))
	if rec := f.postJSON(t, path, "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("a restore without a note = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a-auditor", map[string]any{"note": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor restore = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/bundles/999/restore", "token-a", map[string]any{"note": "x"}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown version = %d, want 404", rec.Code)
	}
	// Tenant B cannot restore tenant A's version.
	if rec := f.postJSON(t, path, "token-b", map[string]any{"note": "x"}); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant's version = %d, want 404", rec.Code)
	}

	rec := f.postJSON(t, path, "token-a", map[string]any{"note": "warn was too weak"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body)
	}
	restored := decode(t, rec.Body)
	v3 := restored["version"].(float64)
	if v3 <= v2 {
		t.Fatalf("restored as v%v, which is not newer than v%v: agents would refuse it", v3, v2)
	}
	if restored["restored_from"] != v1 {
		t.Errorf("restored_from = %v, want %v", restored["restored_from"], v1)
	}

	detail := f.lastAuditDetail(t, "bundle.restore")
	if detail["restored_from"] != v1 || detail["version"] != v3 || detail["note"] != "warn was too weak" {
		t.Errorf("audit = %v", detail)
	}

	// The restored bundle carries v1's content exactly ...
	if body := f.compare(t, v1, v3); len(changesOf(body)) != 0 {
		t.Errorf("v%v vs v%v should not differ: %v", v1, v3, body["changes"])
	}
	// ... and so differs from v2 by the rule that was rolled back.
	c := changeFor(t, f.compare(t, v2, v3), id)
	if c["change"] != "changed" || c["from_version"] != float64(2) || c["to_version"] != float64(1) {
		t.Errorf("v2 -> restored = %v", c)
	}

	// The policy table was not touched: today's edit is pending against it.
	if st := policyStateOf(f.pending(t, "token-a", ""), id); st["state"] != "changed" {
		t.Errorf("after the restore, the edited policy = %v, want changed", st)
	}

	// The history says which version it came from.
	rec = f.do(t, http.MethodGet, "/api/v1/bundles", "token-a")
	newest := decode(t, rec.Body)["bundles"].([]any)[0].(map[string]any)
	if newest["restored_from"] != v1 || newest["note"] != "warn was too weak" {
		t.Errorf("newest bundle = %v", newest)
	}
}

func (f *fixture) compare(t *testing.T, from, to float64) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, fmt.Sprintf("/api/v1/bundles/compare?from=%d&to=%d", int64(from), int64(to)), "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("compare = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["contents_recorded"] != true {
		t.Errorf("contents_recorded = %v", body["contents_recorded"])
	}
	return body
}

func TestCompareRefusesWhatItCannotCompare(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	for _, q := range []string{"", "?from=1", "?from=a&to=1", "?from=0&to=1"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/bundles/compare"+q, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("compare%s = %d, want 400", q, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/compare?from=1&to=7", "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown version = %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/bundles/compare?from=1&to=1", "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant's versions = %d, want 404", rec.Code)
	}
}

func TestRollbackRestoresThePreviousVersionAndClosesTheRollout(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	v1 := f.publish(t, map[string]any{"note": "block"})["version"].(float64)

	status := f.rolloutStatus(t)
	first := status["active"].(map[string]any)
	if first["rollback_to"] != nil {
		t.Errorf("the first bundle has nothing to roll back to: %v", first["rollback_to"])
	}
	if rec := f.postJSON(t, "/api/v1/rollouts/"+first["id"].(string)+"/rollback", "token-a",
		map[string]any{"note": "x"}); rec.Code != http.StatusConflict {
		t.Errorf("rolling back the first bundle = %d %s, want 409", rec.Code, rec.Body)
	}

	f.updatePolicy(t, id, "Block USB", "log")
	v2 := f.publish(t, map[string]any{"note": "warn"})["version"].(float64)
	active := f.rolloutStatus(t)["active"].(map[string]any)
	if active["bundle_version"] != v2 || active["rollback_to"] != v1 {
		t.Fatalf("active = %v, want v%v rolling with rollback to v%v", active, v2, v1)
	}
	rolloutID := active["id"].(string)
	path := "/api/v1/rollouts/" + rolloutID + "/rollback"

	if rec := f.postJSON(t, path, "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("rollback without a note = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"note": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst rollback = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", map[string]any{"note": "x"}); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant's rollout = %d, want 404", rec.Code)
	}

	rec := f.postJSON(t, path, "token-a", map[string]any{"note": "warn let the payroll export out"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("rollback = %d %s", rec.Code, rec.Body)
	}
	back := decode(t, rec.Body)
	v3 := back["version"].(float64)
	if v3 <= v2 || back["restored_from"] != v1 {
		t.Errorf("rollback = %v, want a new version restored from v%v", back, v1)
	}

	detail := f.lastAuditDetail(t, "bundle.restore")
	if detail["rollback_of"] != v2 || detail["restored_from"] != v1 || detail["rollout_id"] != rolloutID {
		t.Errorf("audit = %v", detail)
	}
	if _, ok := detail["superseded_version"]; ok {
		t.Errorf("the rolled-back rollout is closed as rolled back, not superseded: %v", detail)
	}

	status = f.rolloutStatus(t)
	if a := status["active"].(map[string]any); a["bundle_version"] != v3 || a["ring"] != float64(0) {
		t.Errorf("active after rollback = %v, want v%v at the pilot ring", a, v3)
	} else if a["rollback_to"] != nil {
		// v3 is v1's content and v2 was rolled back: nothing earlier differs.
		t.Errorf("rolling back the rollback would offer v%v", a["rollback_to"])
	}
	var old map[string]any
	for _, row := range status["recent"].([]any) {
		if r := row.(map[string]any); r["id"] == rolloutID {
			old = r
		}
	}
	if old == nil || old["status"] != "rolled_back" {
		t.Errorf("the rolled-back rollout = %v, want status rolled_back", old)
	}

	// It cannot be rolled back twice.
	if rec := f.postJSON(t, path, "token-a", map[string]any{"note": "again"}); rec.Code != http.StatusConflict {
		t.Errorf("second rollback = %d, want 409", rec.Code)
	}
}

func TestRollbackOfAHaltedRolloutSkipsBadVersions(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	v1 := f.publish(t, map[string]any{"note": "good"})["version"].(float64)

	f.updatePolicy(t, id, "Block USB", "log")
	f.publish(t, map[string]any{"note": "bad"})
	bad := f.rolloutStatus(t)["active"].(map[string]any)["id"].(string)
	if rec := f.postJSON(t, "/api/v1/rollouts/"+bad+"/halt", "token-a", map[string]any{"reason": "crashes"}); rec.Code != http.StatusOK {
		t.Fatalf("halt = %d %s", rec.Code, rec.Body)
	}

	// A newer bundle published after the halt ...
	f.updatePolicy(t, id, "Block USB", "block")
	f.publish(t, map[string]any{"note": "third"})
	third := f.rolloutStatus(t)["active"].(map[string]any)
	// ... rolls back past the halted one, to v1.
	if third["rollback_to"] != v1 {
		t.Errorf("rollback_to = %v, want v%v (the halted version is known bad)", third["rollback_to"], v1)
	}

	// The halted one has been published over, so rolling it back now would
	// also undo the third: refused, and the status offers no button for it.
	if rec := f.postJSON(t, "/api/v1/rollouts/"+bad+"/rollback", "token-a", map[string]any{"note": "undo"}); rec.Code != http.StatusConflict {
		t.Errorf("rolling back a superseded halted rollout = %d %s, want 409", rec.Code, rec.Body)
	}
	for _, row := range f.rolloutStatus(t)["recent"].([]any) {
		if r := row.(map[string]any); r["id"] == bad && r["rollback_to"] != nil {
			t.Errorf("the halted rollout still offers a rollback: %v", r)
		}
	}
}

func TestAHaltedRolloutCanBeRolledBack(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	v1 := f.publish(t, map[string]any{"note": "good"})["version"].(float64)
	f.updatePolicy(t, id, "Block USB", "log")
	f.publish(t, map[string]any{"note": "bad"})
	bad := f.rolloutStatus(t)["active"].(map[string]any)["id"].(string)
	if rec := f.postJSON(t, "/api/v1/rollouts/"+bad+"/halt", "token-a", map[string]any{"reason": "crashes"}); rec.Code != http.StatusOK {
		t.Fatalf("halt = %d %s", rec.Code, rec.Body)
	}
	for _, row := range f.rolloutStatus(t)["recent"].([]any) {
		if r := row.(map[string]any); r["id"] == bad && r["rollback_to"] != v1 {
			t.Errorf("halted rollout rollback_to = %v, want v%v", r["rollback_to"], v1)
		}
	}
	rec := f.postJSON(t, "/api/v1/rollouts/"+bad+"/rollback", "token-a", map[string]any{"note": "undo"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("rolling back a halted rollout = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["restored_from"]; got != v1 {
		t.Errorf("restored_from = %v, want v%v", got, v1)
	}
}

func (f *fixture) rolloutStatus(t *testing.T) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/rollouts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollouts = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// Fingerprints and datasets are compared by digest: the draft hashes them in
// the database, a publish hashes what it shipped, and an old bundle with no
// recorded manifest is hashed from its payload. All three must agree, or the
// console would report a change nobody made.
func TestFingerprintsAndDatasetsArePendingUntilPublished(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(40)
	if rec := f.upload(t, "token-a", "customers", 40, csv); rec.Code != http.StatusCreated {
		t.Fatalf("dataset = %d %s", rec.Code, rec.Body)
	}
	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("fingerprint = %d %s", rec.Code, rec.Body)
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "customer records to usb", "severity": "high", "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"usb"}},
				map[string]any{"data": map[string]any{"dataset": "customers"}},
			}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}

	body := f.pending(t, "token-a", "")
	if c := changeFor(t, body, "customers"); c["kind"] != "dataset" || c["change"] != "added" {
		t.Errorf("dataset change = %v", c)
	}
	if c := changeFor(t, body, "merger-memo"); c["kind"] != "fingerprint" || c["change"] != "added" {
		t.Errorf("fingerprint change = %v", c)
	}

	f.publish(t, map[string]any{"note": "datasets"})
	if body := f.pending(t, "token-a", ""); scopePending(body) != float64(0) {
		t.Fatalf("after publishing, pending = %v: %v", scopePending(body), body["changes"])
	}

	// A bundle published before manifests were recorded: derived from its
	// payload, it must read the same.
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update policy_bundles set manifest = null where tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatalf("clear manifests: %v", err)
	}
	body = f.pending(t, "token-a", "")
	if scopePending(body) != float64(0) || body["scope"].(map[string]any)["contents_recorded"] != true {
		t.Fatalf("a legacy bundle reads as pending = %v, recorded = %v: %v",
			scopePending(body), body["scope"].(map[string]any)["contents_recorded"], body["changes"])
	}

	// Re-uploading the fingerprint from a different document changes it.
	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo+" Revised terms attached."); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("re-upload = %d %s", rec.Code, rec.Body)
	}
	if c := changeFor(t, f.pending(t, "token-a", ""), "merger-memo"); c["change"] != "changed" {
		t.Errorf("re-uploaded fingerprint = %v, want changed", c)
	}
}
