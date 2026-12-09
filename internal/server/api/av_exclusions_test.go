package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// Rule 22: every member can read the exclusion lists; the per-OS files are
// downloads, and nothing else is served under the path.
func TestAVExclusionListsAreServed(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/agent/av-exclusions", "token-a-analyst")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `C:\\Program Files\\Dataspace One`) {
		t.Fatalf("index = %d %.300s", rec.Code, rec.Body)
	}
	for _, name := range []string{"windows.json", "macos.json", "linux.json", "windows.md", "linux.md"} {
		rec := f.do(t, http.MethodGet, "/api/v1/agent/av-exclusions/"+name, "token-a-auditor")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("%s = %d", name, rec.Code)
		}
	}
	for _, bad := range []string{"plan9.json", "windows.exe", "windows"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/agent/av-exclusions/"+bad, "token-a"); rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d", bad, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/agent/av-exclusions", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d", rec.Code)
	}
}
