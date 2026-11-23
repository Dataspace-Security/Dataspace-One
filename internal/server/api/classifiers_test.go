package api_test

import (
	"net/http"
	"testing"
)

func classifierByID(t *testing.T, body map[string]any, kind, id string) map[string]any {
	t.Helper()
	for _, c := range body["classifiers"].([]any) {
		c := c.(map[string]any)
		if c["kind"] == kind && c["id"] == id {
			return c
		}
	}
	return nil
}

// The library lists every classifier with the policies that use it and
// whether devices have what is saved.
func TestTheClassifierLibrary(t *testing.T) {
	f := newFixture(t)
	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("fingerprint = %d %s", rec.Code, rec.Body)
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Merger memo leaves", "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"data": map[string]any{"fingerprint": "merger-memo"}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}

	read := func() map[string]any {
		rec := f.do(t, http.MethodGet, "/api/v1/classifiers", "token-a-analyst")
		if rec.Code != http.StatusOK {
			t.Fatalf("classifiers = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}

	body := read()
	fp := classifierByID(t, body, "fingerprint", "merger-memo")
	if fp == nil || fp["status"] != "unpublished" {
		t.Fatalf("fingerprint before publish = %v, want unpublished", fp)
	}
	used, _ := fp["used_by"].([]any)
	if len(used) != 1 || used[0].(map[string]any)["name"] != "Merger memo leaves" {
		t.Errorf("used_by = %v", fp["used_by"])
	}
	if l := classifierByID(t, body, "label", "RESTRICTED"); l == nil || l["built_in"] != true {
		t.Errorf("built-in label = %v", l)
	}
	if d := classifierByID(t, body, "detector", "aadhaar"); d == nil || d["status"] != "built_in" {
		t.Errorf("built-in detector = %v", d)
	}

	f.publish(t, map[string]any{"note": "ship the memo rule"})
	if fp := classifierByID(t, read(), "fingerprint", "merger-memo"); fp == nil || fp["status"] != "live" {
		t.Errorf("fingerprint after publish = %v, want live", fp)
	}
}
