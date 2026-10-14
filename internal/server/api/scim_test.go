package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SCIM 2.0 user provisioning, driven the way Okta and Azure AD (Entra) drive
// it: a bearer token from an API key scoped "scim", the Users resource, and
// active=false the day someone leaves.

func (f *fixture) scim(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func scimUser(email, role string) map[string]any {
	return map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    email,
		"displayName": "Neha Sharma",
		"active":      true,
		"emails":      []map[string]any{{"value": email, "primary": true}},
		"roles":       []map[string]any{{"value": role, "primary": true}},
	}
}

func TestAnIdentityProviderDiscoversTheSCIMService(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	for _, path := range []string{"/scim/v2/ServiceProviderConfig", "/scim/v2/ResourceTypes", "/scim/v2/Schemas"} {
		rec := f.scim(t, http.MethodGet, path, token, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/scim+json") {
			t.Errorf("%s = %d %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	// A key without the scope gets nothing here, and a human session token is
	// not a provisioning credential either.
	events, _ := f.createAPIKey(t, "token-a", "splunk-pull", []string{"events:read"}, 30)
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Users", events, nil); rec.Code != http.StatusForbidden {
		t.Errorf("an events:read key on SCIM = %d, want 403", rec.Code)
	}
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Users", "token-a", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an admin's own token on SCIM = %d, want 403: provisioning is a key's job", rec.Code)
	}
}

func TestAJoinerIsProvisionedAndALeaverLosesAccessAtOnce(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)

	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("neha.s@alpha.example", "analyst"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	user := decode(t, rec.Body)
	id, _ := user["id"].(string)
	if id == "" || user["userName"] != "neha.s@alpha.example" || user["active"] != true {
		t.Fatalf("created = %v", user)
	}
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("neha.s@alpha.example", "analyst")); rec.Code != http.StatusConflict {
		t.Errorf("creating the same userName twice = %d, want 409 (uniqueness)", rec.Code)
	}

	// The IdP looks the person up by userName before deciding to create.
	list := f.scim(t, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22NEHA.S@alpha.example%22`, token, nil)
	got := decode(t, list.Body)
	if got["totalResults"] != float64(1) {
		t.Fatalf("filter by userName = %v", got)
	}

	// Leaver: active=false, Okta style (PUT the whole resource).
	off := scimUser("neha.s@alpha.example", "analyst")
	off["active"] = false
	if rec := f.scim(t, http.MethodPut, "/scim/v2/Users/"+id, token, off); rec.Code != http.StatusOK {
		t.Fatalf("deactivate = %d %s", rec.Code, rec.Body)
	}
	members := decode(t, f.do(t, http.MethodGet, "/api/v1/users", "token-a").Body)
	if !strings.Contains(mustJSON(t, members), `"disabled":true`) {
		t.Errorf("the deactivated user is not suspended in the console: %v", members)
	}
	if f.countAudit(t, "scim.user.deactivate") != 1 {
		t.Error("deactivation was not audited")
	}

	// Azure style: PATCH with an operation.
	patch := map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "Replace", "path": "active", "value": "True"}},
	}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, token, patch); rec.Code != http.StatusOK || decode(t, rec.Body)["active"] != true {
		t.Fatalf("reactivate by PATCH = %d %s", rec.Code, rec.Body)
	}

	if rec := f.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, token, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Users/"+id, token, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a deleted user = %d, want 404", rec.Code)
	}
	// Re-hired: provisioning the same address again brings the account back.
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("neha.s@alpha.example", "auditor")); rec.Code != http.StatusCreated {
		t.Fatalf("re-provision = %d %s", rec.Code, rec.Body)
	}
}

func TestSCIMCannotMakeOwnersOrRemoveTheLastOne(t *testing.T) {
	f, owner := newMembersFixture(t)
	token, _ := f.createAPIKey(t, "token-a-owner", "okta-scim", []string{"scim"}, 365)
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("boss@alpha.example", "owner")); rec.Code != http.StatusBadRequest {
		t.Errorf("provision an owner = %d, want 400: only an owner grants owner, in the console", rec.Code)
	}
	if rec := f.scim(t, http.MethodDelete, "/scim/v2/Users/"+owner.ID.String(), token, nil); rec.Code != http.StatusConflict {
		t.Errorf("delete the last owner = %d, want 409", rec.Code)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
