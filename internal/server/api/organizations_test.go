package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// A customer organisation groups workspaces the same person owns; anyone
// in one sees the list, figures only where they are a member, and only an
// owner who owns both can attach another workspace.
func TestOrganizationGroupsWorkspacesTheOwnerOwns(t *testing.T) {
	f := newOpsFixture(t)
	const email = "owner@alpha.example"
	if rec := f.send(t, http.MethodPost, "/api/v1/organization", "token-a", map[string]any{"name": "Acme"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin created an organisation: %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/organization", "token-a-owner", map[string]any{"name": " "}); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank name = %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, "/api/v1/organization", "token-a-owner", map[string]any{"name": "Acme Group"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/organization", "token-a-owner", map[string]any{"name": "Again"}); rec.Code != http.StatusConflict {
		t.Fatalf("second create = %d", rec.Code)
	}

	// Not yet proven by email: tenant B, though owned, cannot be attached.
	ownerB, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantB.ID, Email: email, Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	attach := map[string]any{"slug": f.tenantB.Slug}
	if rec := f.send(t, http.MethodPost, "/api/v1/organization/workspaces", "token-a-owner", attach); rec.Code != http.StatusForbidden {
		t.Fatalf("unverified attach = %d %s", rec.Code, rec.Body)
	}
	f.verifyEmail(t, email)
	if rec := f.send(t, http.MethodPost, "/api/v1/organization/workspaces", "token-a-owner", attach); rec.Code != http.StatusOK {
		t.Fatalf("attach = %d %s", rec.Code, rec.Body)
	}

	// Seen from tenant B, by its owner: both workspaces, and figures for both.
	f.verifier["token-b-owner"] = tenancy.Principal{UserID: ownerB.ID, TenantID: f.tenantB.ID, Email: email, Role: "owner"}
	var got struct {
		Organization *store.Organization `json:"organization"`
		Workspaces   []struct {
			Slug    string `json:"slug"`
			Role    string `json:"role"`
			Devices *int   `json:"devices"`
		} `json:"workspaces"`
	}
	rec = f.send(t, http.MethodGet, "/api/v1/organization", "token-b-owner", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Organization == nil || got.Organization.Name != "Acme Group" || len(got.Workspaces) != 2 {
		t.Fatalf("org from B = %d %s", rec.Code, rec.Body)
	}

	// Tenant B's own analyst is no member of A: A is listed, without figures.
	f.verifier["token-b-analyst"] = tenancy.Principal{UserID: ownerB.ID, TenantID: f.tenantB.ID, Email: "someone@beta.example", Role: "analyst"}
	rec = f.send(t, http.MethodGet, "/api/v1/organization", "token-b-analyst", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	for _, w := range got.Workspaces {
		if w.Slug == f.tenantA.Slug && (w.Role != "" || w.Devices != nil) {
			t.Fatalf("figures of a workspace the caller is not in: %+v", w)
		}
	}

	// Taking both out removes the empty organisation.
	if rec := f.send(t, http.MethodDelete, "/api/v1/organization/workspaces/"+f.tenantB.Slug, "token-a-owner", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("detach = %d %s", rec.Code, rec.Body)
	}
	if _, err := f.env.DB.OrganizationOf(t.Context(), f.tenantB.ID); err != store.ErrNoOrganization {
		t.Fatalf("B still in an organisation: %v", err)
	}
	if rec := f.send(t, http.MethodDelete, "/api/v1/organization/workspaces/"+f.tenantA.Slug, "token-a-owner", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("detach self = %d %s", rec.Code, rec.Body)
	}
	if _, err := f.env.DB.OrganizationOf(t.Context(), f.tenantA.ID); err != store.ErrNoOrganization {
		t.Fatal("an empty organisation was kept")
	}
	for _, a := range []string{"organization.create", "organization.workspace_attach", "organization.workspace_detach"} {
		if len(f.auditActions(t, f.tenantA.ID, a)) == 0 {
			t.Errorf("%s not audited", a)
		}
	}
}
