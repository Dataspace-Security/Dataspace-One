package api_test

import (
	"net/http"
	"testing"
)

// policy_restore_test.go is E-2: one policy's earlier version is put back
// as a new version -- history stays append-only -- with the author on every
// version and the restore audited with its reason.
func TestRestoreOnePolicyVersion(t *testing.T) {
	f := newFixture(t)
	body := func(verdict string, channels ...string) map[string]any {
		return map[string]any{
			"name": "Aadhaar to USB", "severity": "high", "eval_order": 10, "enabled": true,
			"document": map[string]any{
				"match":  map[string]any{"channel": channels},
				"action": map[string]any{"verdict": verdict},
			},
		}
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", body("block", "usb"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["ID"].(string)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+id, "token-a", body("log", "usb", "print")); rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}

	// A reader cannot restore.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/versions/1/restore", "token-a-analyst",
		map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst restore = %d, want 403", rec.Code)
	}
	// The current version and a version that never existed are refused.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/versions/2/restore", "token-a",
		map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("restore current = %d, want 409: %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/versions/9/restore", "token-a",
		map[string]any{}); rec.Code != http.StatusNotFound {
		t.Fatalf("restore missing = %d, want 404: %s", rec.Code, rec.Body)
	}

	rec = f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/versions/1/restore", "token-a",
		map[string]any{"reason": "the log-only trial let copies through"})
	if rec.Code != http.StatusOK {
		t.Fatalf("restore v1 = %d %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body)
	if out["version"] != float64(3) || out["restored_from"] != float64(1) || out["replaced"] != float64(2) {
		t.Fatalf("restore answer = %v", out)
	}

	// v3 is a new version carrying v1's rule; v1 and v2 stay on record, and
	// each names its author.
	rec = f.do(t, http.MethodGet, "/api/v1/policies/"+id+"/versions", "token-a")
	versions := decode(t, rec.Body)["versions"].([]any)
	if len(versions) != 3 {
		t.Fatalf("versions = %d, want 3", len(versions))
	}
	v3 := versions[0].(map[string]any)
	doc := v3["document"].(map[string]any)
	if v3["version"] != float64(3) || doc["action"].(map[string]any)["verdict"] != "block" {
		t.Fatalf("v3 = %v", v3)
	}
	if ch := doc["match"].(map[string]any)["channel"].([]any); len(ch) != 1 || ch[0] != "usb" {
		t.Fatalf("v3 channels = %v", ch)
	}
	for _, v := range versions {
		if v.(map[string]any)["created_by_email"] == nil {
			t.Fatalf("a version has no author: %v", v)
		}
	}
	// The policy's current rule is v1's.
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a").Body)
	if got["CurrentVersion"] != float64(3) {
		t.Fatalf("current version = %v", got["CurrentVersion"])
	}

	if n := f.countAudit(t, "policy.restore"); n != 1 {
		t.Fatalf("policy.restore audit rows = %d, want 1", n)
	}
	d := f.lastAuditDetail(t, "policy.restore")
	if d["restored_version"] != float64(1) || d["replaced_version"] != float64(2) ||
		d["version"] != float64(3) || d["reason"] != "the log-only trial let copies through" {
		t.Fatalf("audit detail = %v", d)
	}
}
