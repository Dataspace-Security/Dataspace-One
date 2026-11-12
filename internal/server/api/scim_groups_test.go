package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatalf("bad uuid %q: %v", s, err)
	}
	return id
}

const scimGroupExt = "urn:dssone:params:scim:schemas:extension:2.0:Group"

// newSCIMFixture is newMembersFixture that also hands back the stub verifier,
// so a test can give a SCIM-provisioned user a console token.
func newSCIMFixture(t *testing.T) (*fixture, stubVerifier, store.User) {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	owner, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f, verifier, owner
}

func scimGroup(name string, members []string, ext map[string]any) map[string]any {
	ms := []map[string]any{}
	for _, m := range members {
		ms = append(ms, map[string]any{"value": m})
	}
	g := map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": name,
		"members":     ms,
	}
	if ext != nil {
		g[scimGroupExt] = ext
	}
	return g
}

func (f *fixture) scimUserID(t *testing.T, token, email, role string) string {
	t.Helper()
	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser(email, role))
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision %s: %d %s", email, rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)
	return id
}

func patchOps(ops ...map[string]any) map[string]any {
	return map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": ops,
	}
}

func TestDeprovisioningRevokesTheTokensTheLeaverCreatedAtOnce(t *testing.T) {
	for _, how := range []string{"deactivate", "delete"} {
		t.Run(how, func(t *testing.T) {
			f, verifier, _ := newSCIMFixture(t)
			scimKey, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
			id := f.scimUserID(t, scimKey, "neha.s@alpha.example", "admin")

			// The new admin mints an API key of their own.
			member, err := f.env.DB.GetMember(context.Background(), f.tenantA.ID, mustUUID(t, id))
			if err != nil {
				t.Fatal(err)
			}
			verifier["token-neha"] = tenancy.Principal{
				UserID: member.ID, TenantID: f.tenantA.ID, Email: member.Email, Role: "admin",
			}
			nehaKey, _ := f.createAPIKey(t, "token-neha", "neha-pull", []string{"events:read"}, 30)
			if rec := f.do(t, http.MethodGet, "/api/v1/events", nehaKey); rec.Code == http.StatusUnauthorized {
				t.Fatalf("the key did not work before the leaver left: %d", rec.Code)
			}

			if how == "deactivate" {
				off := scimUser("neha.s@alpha.example", "admin")
				off["active"] = false
				if rec := f.scim(t, http.MethodPut, "/scim/v2/Users/"+id, scimKey, off); rec.Code != http.StatusOK {
					t.Fatalf("deactivate = %d %s", rec.Code, rec.Body)
				}
			} else if rec := f.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, scimKey, nil); rec.Code != http.StatusNoContent {
				t.Fatalf("delete = %d %s", rec.Code, rec.Body)
			}

			if rec := f.do(t, http.MethodGet, "/api/v1/events", nehaKey); rec.Code != http.StatusUnauthorized {
				t.Errorf("a key the leaver created still works after %s: %d", how, rec.Code)
			}
			// The SCIM key was created by someone else and keeps working.
			if rec := f.scim(t, http.MethodGet, "/scim/v2/Users", scimKey, nil); rec.Code != http.StatusOK {
				t.Errorf("the provisioning key stopped working: %d", rec.Code)
			}
			action := "scim.user.deactivate"
			if how == "delete" {
				action = "scim.user.delete"
			}
			detail := f.lastAuditDetail(t, action)
			if detail["tokens_revoked"] != float64(1) {
				t.Errorf("%s audit detail = %v, want tokens_revoked 1", action, detail)
			}
			if _, ok := detail["sessions_ended"]; !ok {
				t.Errorf("%s audit detail = %v, want sessions_ended", action, detail)
			}
		})
	}
}

func TestASCIMKeyWhoseAccountIsNotAnAdminIsRefused(t *testing.T) {
	f := newFixture(t)
	scimKey, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Users", scimKey, nil); rec.Code != http.StatusOK {
		t.Fatalf("an admin-role SCIM key = %d, want 200", rec.Code)
	}
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`update users set role = 'analyst' where is_service_account and tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/scim/v2/Users", "/scim/v2/Groups", "/scim/v2/Schemas"} {
		if rec := f.scim(t, http.MethodGet, path, scimKey, nil); rec.Code != http.StatusForbidden {
			t.Errorf("an analyst-role SCIM key on %s = %d, want 403: it lacks scim.manage", path, rec.Code)
		}
	}
}

func TestGroupMembershipMapsRolesAndNeverTouchesAnOwner(t *testing.T) {
	f, _, owner := newSCIMFixture(t)
	token, _ := f.createAPIKey(t, "token-a-owner", "okta-scim", []string{"scim"}, 365)
	neha := f.scimUserID(t, token, "neha.s@alpha.example", "analyst")

	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token,
		scimGroup("Auditors", []string{neha, owner.ID.String()}, map[string]any{"role": "auditor"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body)
	}
	group := decode(t, rec.Body)
	gid, _ := group["id"].(string)
	if got := f.userByEmail(t, "neha.s@alpha.example", false)["role"]; got != "auditor" {
		t.Errorf("a member of an auditor group has role %v, want auditor", got)
	}
	if got := f.userByEmail(t, "owner@alpha.example", false)["role"]; got != "owner" {
		t.Errorf("the owner's role became %v: groups must never change an owner", got)
	}
	if f.countAudit(t, "scim.group.create") != 1 {
		t.Error("group creation was not audited")
	}
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, scimGroup("auditors", nil, nil)); rec.Code != http.StatusConflict {
		t.Errorf("a duplicate displayName = %d, want 409", rec.Code)
	}

	// Discovery by displayName, the way an IdP looks a group up.
	list := f.scim(t, http.MethodGet, `/scim/v2/Groups?filter=displayName%20eq%20%22AUDITORS%22`, token, nil)
	if got := decode(t, list.Body); got["totalResults"] != float64(1) {
		t.Errorf("filter by displayName = %v", got)
	}

	// Okta: add a member to a group that maps to admin, then remove with the
	// Azure path form; the role follows each change.
	admins := decode(t, f.scim(t, http.MethodPost, "/scim/v2/Groups", token,
		scimGroup("Admins", nil, map[string]any{"role": "admin"})).Body)
	aid, _ := admins["id"].(string)
	add := patchOps(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": neha}}})
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+aid, token, add); rec.Code != http.StatusOK {
		t.Fatalf("add member = %d %s", rec.Code, rec.Body)
	}
	if got := f.userByEmail(t, "neha.s@alpha.example", false)["role"]; got != "admin" {
		t.Errorf("after joining Admins, role = %v, want admin (highest ranking wins)", got)
	}
	drop := patchOps(map[string]any{"op": "Remove", "path": `members[value eq "` + neha + `"]`})
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+aid, token, drop); rec.Code != http.StatusOK {
		t.Fatalf("remove member = %d %s", rec.Code, rec.Body)
	}
	if got := f.userByEmail(t, "neha.s@alpha.example", false)["role"]; got != "auditor" {
		t.Errorf("after leaving Admins, role = %v, want auditor", got)
	}

	// Changing a group's role mapping re-maps everyone in it.
	remap := patchOps(map[string]any{"op": "replace", "path": scimGroupExt + ":role", "value": "analyst"})
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+gid, token, remap); rec.Code != http.StatusOK {
		t.Fatalf("remap = %d %s", rec.Code, rec.Body)
	}
	if got := f.userByEmail(t, "neha.s@alpha.example", false)["role"]; got != "analyst" {
		t.Errorf("after the group was re-mapped to analyst, role = %v", got)
	}

	// Owner can never be a mapping target, and an unknown member is refused.
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, scimGroup("Bosses", nil, map[string]any{"role": "owner"})); rec.Code != http.StatusBadRequest {
		t.Errorf("a group mapped to owner = %d, want 400", rec.Code)
	}
	bad := patchOps(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": "00000000-0000-4000-8000-000000000000"}}})
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+gid, token, bad); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown member = %d, want 400", rec.Code)
	}

	// Deleting the group leaves people with the role they have.
	if rec := f.scim(t, http.MethodDelete, "/scim/v2/Groups/"+gid, token, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete group = %d %s", rec.Code, rec.Body)
	}
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Groups/"+gid, token, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a deleted group = %d, want 404", rec.Code)
	}
	if got := f.userByEmail(t, "neha.s@alpha.example", false)["role"]; got != "analyst" {
		t.Errorf("after the group was deleted, role = %v, want it left alone", got)
	}
}

// A group's rbacRole lands on every member, so a key may only mint a role it
// fully holds -- the same rule the direct role-grant API enforces. Regression
// test for the Stage 5 review finding: applyGroupExt checked that the role
// existed but not that the key held it.
func TestGroupRBACRoleGrantHonoursWhatTheKeyItselfHolds(t *testing.T) {
	f, _, _ := newSCIMFixture(t)
	adminKey, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)

	// A SCIM key's service account resolves to the admin role, so it holds the
	// admin permission set. Two custom roles exercise the guard both ways:
	// one carrying a permission the key does NOT hold, one it does.
	roles := []struct {
		name  string
		perms []string
	}{
		{"finance", []string{"billing.change"}},   // owner-only: admin does not hold it
		{"publisher", []string{"policy.publish"}}, // admin holds it
	}
	for _, r := range roles {
		if _, err := f.env.DB.CreateRBACRole(context.Background(), store.RBACRole{
			TenantID: f.tenantA.ID, Name: r.name, Permissions: r.perms,
		}); err != nil {
			t.Fatalf("create role %s: %v", r.name, err)
		}
	}

	// The key may not mint a role it does not fully hold.
	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", adminKey,
		scimGroup("Finance", nil, map[string]any{"rbacRole": "finance"}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("admin key grants a role it does not hold = %d %s, want 403", rec.Code, rec.Body)
	}

	// A role the key does fully hold is admitted -- the refusal is about
	// holding the permission, not the name.
	rec = f.scim(t, http.MethodPost, "/scim/v2/Groups", adminKey,
		scimGroup("Publishers", nil, map[string]any{"rbacRole": "publisher"}))
	if rec.Code != http.StatusCreated {
		t.Errorf("admin key grants a role it fully holds = %d %s, want 201", rec.Code, rec.Body)
	}

	// An unknown role stays a validation 400, distinct from the 403 above.
	rec = f.scim(t, http.MethodPost, "/scim/v2/Groups", adminKey,
		scimGroup("Nobody", nil, map[string]any{"rbacRole": "ghost"}))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown rbacRole = %d %s, want 400", rec.Code, rec.Body)
	}
}

func TestSCIMDiscoveryListsGroups(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	rec := f.scim(t, http.MethodGet, "/scim/v2/ResourceTypes", token, nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["totalResults"] != float64(2) {
		t.Errorf("ResourceTypes = %d %s, want User and Group", rec.Code, rec.Body)
	}
}
