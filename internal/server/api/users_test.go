package api_test

import (
	"net/http"
	"testing"
)

// GET /api/v1/users and GET /api/v1/tenant -- previously wired on the server
// but reached by no console page and covered by no test. Both now back the
// console's own "Users" section (Settings.tsx); these are the first tests
// either handler has had.

func TestListUsersReturnsTheTenantsHumanAccounts(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	users, ok := body["users"].([]any)
	if !ok {
		t.Fatalf("no users array in %v", body)
	}

	// The fixture seeds admin@alpha.example, analyst@alpha.example,
	// evidence@alpha.example, and auditor@alpha.example for tenant A.
	byEmail := map[string]map[string]any{}
	for _, u := range users {
		row := u.(map[string]any)
		byEmail[row["email"].(string)] = row
	}
	if len(byEmail) != 4 {
		t.Fatalf("got %d user(s), want 4: %v", len(byEmail), byEmail)
	}

	admin, ok := byEmail["admin@alpha.example"]
	if !ok {
		t.Fatalf("admin@alpha.example missing from %v", byEmail)
	}
	// The property this test actually exists for: snake_case wire keys, not
	// the bare Go field names (ID, MayViewEvidence, ...) store.User's own
	// lack of json tags would otherwise ship. id/email/role are load-bearing
	// for the console table; may_view_evidence and disabled are the same
	// convention this codebase uses everywhere else.
	for _, key := range []string{"id", "email", "role", "may_view_evidence", "disabled"} {
		if _, present := admin[key]; !present {
			t.Errorf("admin row missing key %q (got keys %v) -- wire format regressed to bare Go field names", key, admin)
		}
	}
	if admin["role"] != "admin" {
		t.Errorf("admin role = %v, want admin", admin["role"])
	}

	evidence, ok := byEmail["evidence@alpha.example"]
	if !ok {
		t.Fatal("evidence@alpha.example missing")
	}
	if evidence["may_view_evidence"] != true {
		t.Errorf("evidence@alpha.example may_view_evidence = %v, want true", evidence["may_view_evidence"])
	}
}

func TestListUsersExcludesServiceAccounts(t *testing.T) {
	f := newFixture(t)
	f.createServiceAccount(t, "ci-bot@alpha.example", "analyst")

	rec := f.do(t, http.MethodGet, "/api/v1/users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	users, _ := body["users"].([]any)
	for _, u := range users {
		row := u.(map[string]any)
		if row["email"] == "ci-bot@alpha.example" {
			t.Errorf("service account ci-bot@alpha.example appeared in the human user list: %v", row)
		}
	}
}

func TestListUsersDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/users", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	users, _ := body["users"].([]any)
	for _, u := range users {
		row := u.(map[string]any)
		if email, _ := row["email"].(string); email == "admin@alpha.example" {
			t.Error("tenant B's user list includes tenant A's admin")
		}
	}
}

func TestListUsersRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/users", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestGetTenantReturnsTheCallersOwnTenant(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/tenant", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["slug"] != f.tenantA.Slug {
		t.Errorf("slug = %v, want %q", body["slug"], f.tenantA.Slug)
	}
	if body["id"] != f.tenantA.ID.String() {
		t.Errorf("id = %v, want %q", body["id"], f.tenantA.ID.String())
	}
}

func TestGetTenantRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/tenant", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}
