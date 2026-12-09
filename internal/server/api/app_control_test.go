package api_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestAppControlRulesAPI(t *testing.T) {
	f := newOpsFixture(t)
	base := "/api/v1/app-control/rules"
	for _, bad := range []map[string]any{
		{"match": "sha256", "value": "abc"},
		{"match": "path", "value": "relative/path"},
		{"match": "name", "value": "/usr/bin/nc"},
		{"match": "regex", "value": "x"},
		{"match": "name", "value": ""},
	} {
		if rec := f.send(t, http.MethodPost, base, "token-a-owner", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d", bad, rec.Code)
		}
	}
	if rec := f.send(t, http.MethodPost, base, "token-a-analyst", map[string]any{"match": "name", "value": "nc"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	sha := strings.Repeat("AB", 32)
	rec := f.send(t, http.MethodPost, base, "token-a-owner", map[string]any{"match": "sha256", "value": sha, "note": "known bad"})
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), strings.ToLower(sha)) {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPost, base, "token-a-owner", map[string]any{"match": "sha256", "value": sha}); rec.Code != http.StatusConflict {
		t.Errorf("duplicate = %d", rec.Code)
	}
	rec = f.send(t, http.MethodGet, base, "token-a-owner", nil)
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), `"match"`) != 1 {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	id := rec.Body.String()[strings.Index(rec.Body.String(), `"id":"`)+6:][:36]
	if rec := f.send(t, http.MethodDelete, base+"/"+id, "token-a-owner", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodDelete, base+"/"+id, "token-a-owner", nil); rec.Code != http.StatusNotFound {
		t.Errorf("second delete = %d", rec.Code)
	}
	for _, a := range []string{"app_control.rule.add", "app_control.rule.delete"} {
		if len(f.auditActions(t, f.tenantA.ID, a)) != 1 {
			t.Errorf("%s not audited", a)
		}
	}
}
