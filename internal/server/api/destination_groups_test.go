package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// destination_groups_test.go: the named destination-group API. The property
// under test is that a group a policy references by slug stays resolvable --
// the URL tester answers with the endpoint's own host matcher, and a delete
// is refused while an enabled policy still names the group, so a rule can
// never silently expand to nothing.

type testRow struct {
	Slug      string   `json:"slug"`
	Matched   bool     `json:"matched"`
	ByPattern []string `json:"by_pattern"`
}

func TestDestinationGroupsCRUDAndURLTester(t *testing.T) {
	f := newFixture(t)

	// A group with host patterns and a kind tag.
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/destination-groups", "token-a", map[string]any{
		"slug": "genai", "name": "GenAI services",
		"domains": []string{"*.openai.com", "claude.ai", "gemini.google.com"},
		"kind":    "personal",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT genai = %d: %s", rec.Code, rec.Body)
	}

	// The URL tester answers with the endpoint's matcher: api.openai.com sits
	// under the "*.openai.com" wildcard, so genai is a match.
	rec = f.do(t, http.MethodGet, "/api/v1/destination-groups/test?url=https://api.openai.com/v1", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("tester = %d: %s", rec.Code, rec.Body)
	}
	var tester struct {
		Host   string    `json:"host"`
		Groups []testRow `json:"groups"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&tester); err != nil {
		t.Fatalf("decode tester: %v", err)
	}
	if tester.Host != "api.openai.com" {
		t.Fatalf("tester host = %q, want api.openai.com", tester.Host)
	}
	matched := map[string]bool{}
	for _, g := range tester.Groups {
		matched[g.Slug] = g.Matched
	}
	if !matched["genai"] {
		t.Fatalf("genai not marked matched for api.openai.com: %s", rec.Body)
	}

	// A host no group covers is not a match.
	rec = f.do(t, http.MethodGet, "/api/v1/destination-groups/test?url=https://example.com", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("tester (no match) = %d: %s", rec.Code, rec.Body)
	}
	var noMatch struct {
		Groups []testRow `json:"groups"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&noMatch)
	for _, g := range noMatch.Groups {
		if g.Matched {
			t.Fatalf("example.com matched %s (%v), want no match", g.Slug, g.ByPattern)
		}
	}

	// A bad slug is refused at the API with a readable answer.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/destination-groups", "token-a", map[string]any{
		"slug": "Bad Slug", "name": "x", "domains": []string{"a.example"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad slug = %d, want 400: %s", rec.Code, rec.Body)
	}

	// An enabled policy that names the group blocks the delete: the rule would
	// expand to nothing and stop matching with no alarm.
	policy := map[string]any{
		"name":    "protect genai uploads",
		"enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"destination": map[string]any{"groups": []string{"genai"}}},
			"action": map[string]any{"verdict": "block"},
		},
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/policies", "token-a", policy)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("create a policy naming genai = %d: %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodDelete, "/api/v1/destination-groups/genai", "token-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete a referenced group = %d, want 409: %s", rec.Code, rec.Body)
	}

	// The list shows the group.
	rec = f.do(t, http.MethodGet, "/api/v1/destination-groups", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body)
	}
	var list struct {
		Groups []testRow `json:"groups"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&list)
	if len(list.Groups) == 0 {
		t.Fatalf("list was empty, want at least the genai group: %s", rec.Body)
	}

	if n := f.countAudit(t, "destination_group.put"); n != 1 {
		t.Fatalf("audit rows for put = %d, want 1", n)
	}
}
