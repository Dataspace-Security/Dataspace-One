package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a", map[string]any{
		"slug": "genai", "name": "GenAI services",
		"domains": []string{"*.openai.com", "claude.ai", "gemini.google.com"},
		"kind":    "personal",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST genai = %d: %s", rec.Code, rec.Body)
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
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a", map[string]any{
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

	if n := f.countAudit(t, "destination_group.create"); n != 1 {
		t.Fatalf("audit rows for create = %d, want 1", n)
	}
}

// TestDestinationGroupCreateNeverOverwrites is DS-1: "New list" with a slug
// or a name that is already taken is refused with a 409 naming the existing
// list, and the existing list's hosts are untouched.
func TestDestinationGroupCreateNeverOverwrites(t *testing.T) {
	f := newFixture(t)
	create := func(body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		return f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a", body)
	}
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"}
	if rec := create(map[string]any{"slug": "qa-list", "name": "QA list", "domains": hosts}); rec.Code != http.StatusCreated {
		t.Fatalf("first create = %d: %s", rec.Code, rec.Body)
	}

	// Same slug: refused, and it names the list.
	rec := create(map[string]any{"slug": "qa-list", "name": "QA list", "domains": []string{"x.example.com"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate slug = %d, want 409: %s", rec.Code, rec.Body)
	}
	var body struct {
		Error    string `json:"error"`
		Code     string `json:"code"`
		Existing struct {
			Slug string `json:"slug"`
		} `json:"existing"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&body)
	if body.Code != "destination_group_exists" || body.Existing.Slug != "qa-list" ||
		!strings.Contains(body.Error, `"QA list" already exists`) {
		t.Fatalf("409 body = %+v", body)
	}

	// Same name under another slug, case-insensitively: refused too.
	if rec := create(map[string]any{"slug": "qa-list-2", "name": "qa LIST", "domains": []string{"x.example.com"}}); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name = %d, want 409: %s", rec.Code, rec.Body)
	}

	// The original list still has its six hosts.
	g := groupBySlug(t, f, "qa-list")
	if len(g.Domains) != 6 {
		t.Fatalf("existing list was changed: %v", g.Domains)
	}
	// The old collection PUT that upserted is gone.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/destination-groups", "token-a",
		map[string]any{"slug": "qa-list", "name": "QA list", "domains": []string{"x.example.com"}}); rec.Code == http.StatusOK {
		t.Fatalf("collection PUT still upserts: %s", rec.Body)
	}
}

// TestDestinationGroupHostValidation is DS-2's first half: each pattern must
// be a host the endpoint can match, and a phrase is one bad entry, not three
// hosts.
func TestDestinationGroupHostValidation(t *testing.T) {
	f := newFixture(t)
	for _, bad := range []string{"not a host!!", "a", "intranet", "*.com", "10.0.0.0/8", "host!!.example.com", "-bad.example.com", "1.2.3"} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a",
			map[string]any{"slug": "bad", "name": "Bad", "domains": []string{bad}})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%q = %d, want 400: %s", bad, rec.Code, rec.Body)
		}
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a",
		map[string]any{"slug": "good", "name": "Good", "domains": []string{
			"Files.Example.com.", "*.openai.com", "10.1.2.3", "2001:db8::1", "xn--80ak6aa92e.com", "files.example.com"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid hosts = %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		Group struct {
			Domains []string `json:"domains"`
		} `json:"group"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&out)
	want := []string{"files.example.com", "*.openai.com", "10.1.2.3", "2001:db8::1", "xn--80ak6aa92e.com"}
	if strings.Join(out.Group.Domains, ",") != strings.Join(want, ",") {
		t.Fatalf("domains = %v, want %v", out.Group.Domains, want)
	}
}

// TestDestinationGroupEditPrecondition is DS-2's second half: an edit must
// carry the updated_at it read, and an edit made from a stale read is a 409
// that writes nothing.
func TestDestinationGroupEditPrecondition(t *testing.T) {
	f := newFixture(t)
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", "token-a",
		map[string]any{"slug": "shared", "name": "Shared", "domains": []string{"a.example.com"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	var created struct {
		Group struct {
			UpdatedAt string `json:"updated_at"`
		} `json:"group"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&created)
	read := created.Group.UpdatedAt

	edit := func(domains []string, expected string) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"name": "Shared", "domains": domains}
		if expected != "" {
			body["expected_updated_at"] = expected
		}
		return f.sendJSON(t, http.MethodPut, "/api/v1/destination-groups/shared", "token-a", body)
	}

	if rec := edit([]string{"a.example.com", "b.example.com"}, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("edit without a precondition = %d, want 400: %s", rec.Code, rec.Body)
	}
	// Admin 1 adds b, from the read.
	if rec := edit([]string{"a.example.com", "b.example.com"}, read); rec.Code != http.StatusOK {
		t.Fatalf("first edit = %d: %s", rec.Code, rec.Body)
	}
	// Admin 2, from the same stale read, adds c: refused, nothing written.
	rec = edit([]string{"a.example.com", "c.example.com"}, read)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale edit = %d, want 409: %s", rec.Code, rec.Body)
	}
	g := groupBySlug(t, f, "shared")
	if strings.Join(g.Domains, ",") != "a.example.com,b.example.com" {
		t.Fatalf("stale edit wrote: %v", g.Domains)
	}
	// An edit of a list that does not exist is a 404, not a create.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/destination-groups/nope", "token-a",
		map[string]any{"name": "Nope", "domains": []string{"a.example.com"}, "expected_updated_at": read})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("edit of a missing list = %d, want 404: %s", rec.Code, rec.Body)
	}
	if n := f.countAudit(t, "destination_group.put"); n != 1 {
		t.Fatalf("audit rows for put = %d, want 1", n)
	}
}

// groupBySlug reads one group back through the list endpoint.
func groupBySlug(t *testing.T, f *fixture, slug string) struct{ Domains []string } {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/destination-groups", "token-a")
	var list struct {
		Groups []struct {
			Slug    string   `json:"slug"`
			Domains []string `json:"domains"`
		} `json:"groups"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	for _, g := range list.Groups {
		if g.Slug == slug {
			return struct{ Domains []string }{g.Domains}
		}
	}
	t.Fatalf("no group %s: %s", slug, rec.Body)
	return struct{ Domains []string }{}
}
