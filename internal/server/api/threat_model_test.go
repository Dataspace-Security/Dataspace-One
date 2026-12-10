package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestThreatModelIsReadByReviewersOnly(t *testing.T) {
	f := newOpsFixture(t)
	get := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/security/threat-model", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		return rec
	}
	for _, role := range []string{"owner", "admin", "auditor"} {
		rec := get(f.as(t, role))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", role, rec.Code, rec.Body)
		}
		var doc struct {
			Title  string `json:"title"`
			Blocks []struct {
				Kind string `json:"kind"`
			} `json:"blocks"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Title == "" || len(doc.Blocks) < 20 {
			t.Fatalf("%s: %v %q %d blocks", role, err, doc.Title, len(doc.Blocks))
		}
		// The customer view: no source files, PRD numbers or migrations.
		for _, leak := range []string{".go`", "PRD ", "internal/", "(0470", "store/isolation_test"} {
			if strings.Contains(rec.Body.String(), leak) {
				t.Errorf("%s: the threat model still shows %q", role, leak)
			}
		}
	}
	for _, role := range []string{"analyst", "employee"} {
		if rec := get(f.as(t, role)); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", role, rec.Code)
		}
	}
	if rec := get("no-such-token"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", rec.Code)
	}
}
