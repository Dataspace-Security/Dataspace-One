package api_test

import (
	"context"
	"net/http"
	"testing"
)

// After migration 0124 the Policies page must not call a policy "changed,
// not live" just because 0124 rewrote its create_incident to the verdict
// rule: the bundle live at the upgrade already behaves that way, since
// ingest ignores the flag on a pre-cutover bundle. An author's own edit to
// the flag after the upgrade must still show.
func TestTheCreateIncidentBackfillIsNotAPendingChange(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	create := func(name, verdict string, incident bool) string {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name": name, "severity": "high", "eval_order": 10, "enabled": true,
			"document": map[string]any{
				"match":  map[string]any{"channel": []string{"usb"}},
				"action": map[string]any{"verdict": verdict, "create_incident": incident},
			},
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["ID"].(string)
	}
	// What the old editor wrote: the box ticked on a record-only policy, and
	// a block someone had cleared it on.
	loudLog := create("Record USB", "log", true)
	quietBlock := create("Block USB quietly", "block", false)
	f.publish(t, map[string]any{"note": "before the upgrade"})

	// The upgrade, as 0124 leaves this tenant: the bundle is from before the
	// cutover, and the stored documents say what the verdict rule did.
	admin := f.env.AdminConn(t)
	for _, q := range []string{
		`update policy_bundles set honours_create_incident = false where tenant_id = $1`,
		`update policy_versions
		 set document = jsonb_set(document, '{action,create_incident}',
		     to_jsonb(coalesce(document #>> '{action,verdict}', '')
		              in ('warn','justify','approve','block','quarantine','encrypt')))
		 where tenant_id = $1 and jsonb_typeof(document -> 'action') = 'object'`,
	} {
		if _, err := admin.Exec(ctx, q, f.tenantA.ID); err != nil {
			t.Fatalf("upgrade: %v", err)
		}
	}

	body := f.pending(t, "token-a", "")
	if scopePending(body) != float64(0) || len(changesOf(body)) != 0 {
		t.Errorf("straight after the upgrade, pending = %v, changes = %v", scopePending(body), body["changes"])
	}
	for _, id := range []string{loudLog, quietBlock} {
		if st := policyStateOf(body, id); st["state"] != "live" {
			t.Errorf("policy %s state = %v, want live", id, st)
		}
	}

	// An explicit choice made after the upgrade is a change: ticking the box
	// on the record-only policy again.
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+loudLog, "token-a", map[string]any{
		"name": "Record USB", "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "log", "create_incident": true},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update policy = %d %s", rec.Code, rec.Body)
	}
	body = f.pending(t, "token-a", "")
	if scopePending(body) != float64(1) {
		t.Errorf("after ticking the box, pending = %v, want 1: %v", scopePending(body), body["changes"])
	}
	if c := changeFor(t, body, loudLog); c["change"] != "changed" {
		t.Errorf("change = %v, want changed", c)
	}
	if st := policyStateOf(body, loudLog); st["state"] != "changed" {
		t.Errorf("policy state = %v, want changed", st)
	}
	if st := policyStateOf(body, quietBlock); st["state"] != "live" {
		t.Errorf("the untouched block policy's state = %v, want live", st)
	}
}
