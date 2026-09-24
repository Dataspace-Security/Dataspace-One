package api_test

import (
	"net/http"
	"testing"
)

// GET /api/v1/policies/{id}/versions has been wired since PublishVersion
// shipped -- every create and every update writes an immutable version, and
// handleSetPolicyEnabled's own doc comment treats "the version history is
// readable" as a load-bearing fact -- but had no test at this layer either.
// The store-level ListPolicyVersions tests (internal/server/store) cover
// ordering and tenant scoping directly against the DB; these cover the HTTP
// envelope and who may call it.

func (f *fixture) versions(t *testing.T, id, token string) *http.Response {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/policies/"+id+"/versions", token)
	return rec.Result()
}

func TestListPolicyVersionsReturnsWhatWasPublished(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	resp := f.versions(t, id, "token-a")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := decode(t, resp.Body)
	versions, ok := body["versions"].([]any)
	if !ok {
		t.Fatalf("versions is not an array: %v", body)
	}
	if len(versions) != 1 {
		t.Fatalf("got %d versions, want 1 (the create)", len(versions))
	}
	first, ok := versions[0].(map[string]any)
	if !ok {
		t.Fatalf("versions[0] is not an object: %v", versions[0])
	}
	if v, _ := first["version"].(float64); v != 1 {
		t.Errorf("versions[0].version = %v, want 1", first["version"])
	}
	if first["document"] == nil {
		t.Error("versions[0].document is missing")
	}
	if first["created_at"] == nil {
		t.Error("versions[0].created_at is missing")
	}
}

func TestListPolicyVersionsGrowsWithEachUpdate(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	if resp := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+id, "token-a", map[string]any{
		"name": "Block Aadhaar", "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"email"}},
			"action": map[string]any{"verdict": "block"},
		},
	}).Result(); resp.StatusCode != http.StatusOK {
		t.Fatalf("update: status = %d, want 200", resp.StatusCode)
	}

	resp := f.versions(t, id, "token-a")
	body := decode(t, resp.Body)
	versions, _ := body["versions"].([]any)
	if len(versions) != 2 {
		t.Fatalf("got %d versions after one update, want 2", len(versions))
	}
	// Newest first.
	newest, _ := versions[0].(map[string]any)
	if v, _ := newest["version"].(float64); v != 2 {
		t.Errorf("versions[0].version = %v, want 2 -- not newest-first", newest["version"])
	}
}

// Reading history is not an admin-only act: an analyst who is allowed to look
// at a policy's current rule is allowed to look at what it used to say too.
func TestAnyAuthenticatedRoleCanReadPolicyVersionHistory(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if resp := f.versions(t, id, token); resp.StatusCode != http.StatusOK {
			t.Errorf("token %q: status = %d, want 200", token, resp.StatusCode)
		}
	}
}

// Row-level security hides the rows, so this reads as an empty list rather
// than an error -- the same shape ListPolicyVersions' own store-level test
// already proves at the DB layer, checked here through the actual HTTP path.
func TestAnotherTenantSeesNoVersionHistoryForThisTenantsPolicy(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	resp := f.versions(t, id, "token-b")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (RLS hides the rows rather than erroring)", resp.StatusCode)
	}
	body := decode(t, resp.Body)
	versions, _ := body["versions"].([]any)
	if len(versions) != 0 {
		t.Errorf("tenant B read %d of tenant A's policy versions, want 0", len(versions))
	}
}

func TestPolicyVersionsMalformedIDIsRefused(t *testing.T) {
	f := newFixture(t)
	resp := f.versions(t, "not-a-uuid", "token-a")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}
