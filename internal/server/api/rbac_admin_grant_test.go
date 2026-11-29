package api_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func userCustomRoles(t *testing.T, f *fixture, id string) []string {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/rbac/users/"+id+"/roles", "token-a-owner")
	if rec.Code != http.StatusOK {
		t.Fatalf("read roles = %d %s", rec.Code, rec.Body)
	}
	var out []string
	for _, r := range decode(t, rec.Body)["roles"].([]any) {
		out = append(out, r.(string))
	}
	return out
}

// Govern/Admin live test N7: with the Owner/Admin gate on, an owner gave an
// analyst a custom role holding rbac.manage, billing.change and
// approval.configure, and it applied at once. Such a grant is now an
// Owner/Admin grant and waits for a second person, whether it is an
// assignment, a permission added to a role someone below Admin holds, or a
// SCIM group mapping.
func TestACustomRoleWithAdminLevelPermissionsWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	az.createRole(t, "shadow-owner", "rbac.manage", "billing.change", "approval.configure")
	az.createRole(t, "reader", "export.read")
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	analyst := az.ids["approver"].String()

	// An ordinary custom role still applies at once.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+analyst+"/roles", "token-a-owner",
		map[string]any{"roles": []string{"reader"}}); rec.Code != http.StatusOK {
		t.Fatalf("ordinary custom role = %d %s, want 200", rec.Code, rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+analyst+"/roles", "token-a-owner",
		map[string]any{"roles": []string{"reader", "shadow-owner"}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("admin-level custom role = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	if got := userCustomRoles(t, f, analyst); slices.Contains(got, "shadow-owner") {
		t.Fatalf("the role applied before approval: %v", got)
	}
	facts, _ := heldFacts(t, f, id)
	if facts["Person"] != "approver@alpha.example" || !strings.Contains(facts["Custom roles after the change"], "shadow-owner") {
		t.Errorf("facts = %v", facts)
	}
	// The analyst it would elevate cannot approve it; an admin can.
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-approver", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("the elevated analyst approving = %d, want 403", rec.Code)
	}
	approve(t, f, id, "token-a")
	if got := userCustomRoles(t, f, analyst); !slices.Contains(got, "shadow-owner") {
		t.Fatalf("after approval roles = %v", got)
	}

	// Adding an admin-level permission to a role an analyst holds is held too.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/rbac/roles/reader", "token-a-owner",
		map[string]any{"permissions": []string{"export.read", "retention.change"}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("adding retention.change to a held role = %d %s, want 202", rec.Code, rec.Body)
	}
	// A permission that is not admin-level is not.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/roles/reader", "token-a-owner",
		map[string]any{"permissions": []string{"export.read", "people.identify"}}); rec.Code != http.StatusOK {
		t.Fatalf("adding people.identify = %d %s, want 200", rec.Code, rec.Body)
	}
}

// A SCIM push cannot map a group to such a role while the gate is on.
func TestASCIMGroupCannotMapAnAdminLevelCustomRoleWhileGated(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	az.createRole(t, "ops-admin", "policy.publish")
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	body := scimRoleGroup("Ops", "")
	ext := body["urn:dssone:params:scim:schemas:extension:2.0:Group"].(map[string]any)
	delete(ext, "role")
	ext["rbacRole"] = "ops-admin"
	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Owner- or Admin-equivalent") {
		t.Fatalf("SCIM group with an admin-level custom role = %d %s, want 403", rec.Code, rec.Body)
	}
}
