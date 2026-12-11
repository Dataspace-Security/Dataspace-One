package api_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Fine-grained RBAC (internal/server/rbac) through the HTTP surface: the
// converted guards must admit exactly the roles the old guards did, custom
// roles must only add, and everything unknown must be denied.

type authzFixture struct {
	*fixture
	ids map[string]uuid.UUID // principal name -> user id
}

// newAuthzFixture is newFixture plus an owner and two analysts who will be
// given single-permission custom roles. Tokens: token-a-owner, token-a
// (admin), token-a-analyst, token-a-auditor, token-a-approver and
// token-a-deployer (both analysts).
func newAuthzFixture(t *testing.T) *authzFixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	az := &authzFixture{fixture: f, ids: map[string]uuid.UUID{}}
	for _, u := range []struct{ name, email, role string }{
		{"owner", "owner@alpha.example", "owner"},
		{"approver", "approver@alpha.example", "analyst"},
		{"deployer", "deployer@alpha.example", "analyst"},
	} {
		created, err := f.env.DB.CreateUser(context.Background(), store.User{
			TenantID: f.tenantA.ID, Email: u.email, Role: u.role,
		})
		if err != nil {
			t.Fatalf("create %s: %v", u.name, err)
		}
		az.ids[u.name] = created.ID
		verifier["token-a-"+u.name] = tenancy.Principal{
			UserID: created.ID, TenantID: f.tenantA.ID, Email: u.email, Role: u.role,
		}
	}
	return az
}

func (az *authzFixture) createRole(t *testing.T, name string, perms ...string) {
	t.Helper()
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/rbac/roles", "token-a-owner",
		map[string]any{"name": name, "permissions": perms})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create role %s: %d %s", name, rec.Code, rec.Body)
	}
}

func (az *authzFixture) assign(t *testing.T, user string, roles ...string) {
	t.Helper()
	if roles == nil {
		roles = []string{}
	}
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+az.ids[user].String()+"/roles",
		"token-a-owner", map[string]any{"roles": roles})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign %v to %s: %d %s", roles, user, rec.Code, rec.Body)
	}
}

// guardAllows is whether a request got past the guard. The handlers behind
// the guard then answer 400/404/503 for the empty requests used here, which
// is not what these tests are about.
func guardAllows(code int) bool {
	return code != http.StatusForbidden && code != http.StatusUnauthorized
}

type authzRoute struct {
	name, method, path string
	// allowed are the principals (by name) that must get past the guard.
	allowed []string
}

func authzRoutes() []authzRoute {
	adminUp := []string{"owner", "admin"}
	incident := uuid.NewString()
	return []authzRoute{
		{"package approve", "POST", "/api/v1/patch/packages/p1/approve", append([]string{"approver"}, adminUp...)},
		{"deployment create", "POST", "/api/v1/patch/deployments", append([]string{"deployer"}, adminUp...)},
		{"deployment pause", "POST", "/api/v1/patch/deployments/d1/pause", append([]string{"deployer"}, adminUp...)},
		{"deployment advance through every ring", "POST", "/api/v1/patch/deployments/d1/advance-all", append([]string{"deployer"}, adminUp...)},
		{"deployment approve", "POST", "/api/v1/patch/deployments/d1/approve", append([]string{"approver"}, adminUp...)},
		{"deployment reject", "POST", "/api/v1/patch/deployments/d1/reject", append([]string{"approver"}, adminUp...)},
		{"install now", "POST", "/api/v1/patch/deployments/d1/install", adminUp},
		{"retry failed machines", "POST", "/api/v1/patch/deployments/d1/retry-failed", append([]string{"deployer"}, adminUp...)},
		{"halt new patch installs", "POST", "/api/v1/patch/install-halt", append([]string{"deployer"}, adminUp...)},
		{"bundle intake", "POST", "/api/v1/patch/bundles", adminUp},
		{"trusted key", "POST", "/api/v1/patch/keys", adminUp},
		{"policy create", "POST", "/api/v1/policies", adminUp},
		{"policy publish", "POST", "/api/v1/bundles/publish", adminUp},
		{"incident assign", "POST", "/api/v1/incidents/" + incident + "/assign",
			[]string{"owner", "admin", "analyst", "approver", "deployer"}},
		{"incident resolve", "POST", "/api/v1/incidents/" + incident + "/resolve",
			[]string{"owner", "admin", "analyst", "approver", "deployer"}},
		{"kill switch", "PUT", "/api/v1/enforcement", adminUp},
		{"retention", "PUT", "/api/v1/retention", adminUp},
		{"rollout halt", "POST", "/api/v1/rollouts/" + uuid.NewString() + "/halt", adminUp},
		{"rollout pause", "POST", "/api/v1/rollouts/" + uuid.NewString() + "/pause", adminUp},
		{"rollout resume", "POST", "/api/v1/rollouts/" + uuid.NewString() + "/resume", adminUp},
		{"rollout promote through every ring", "POST", "/api/v1/rollouts/" + uuid.NewString() + "/promote-all", adminUp},
		{"agent update promote through every ring", "POST", "/api/v1/agent-update/" + uuid.NewString() + "/promote-all", adminUp},
		{"automatic agent updates", "PUT", "/api/v1/agent-update/auto", adminUp},
		{"device agent update now", "POST", "/api/v1/devices/" + uuid.NewString() + "/agent-update", adminUp},
		{"device agent update mode", "PUT", "/api/v1/devices/" + uuid.NewString() + "/agent-update/mode", adminUp},
		{"restart the agent only", "POST", "/api/v1/devices/" + uuid.NewString() + "/agent-restart", adminUp},
		// The full activity log's records: whoever triages incidents or reads
		// exports (here, every built-in role).
		{"activity records", "GET", "/api/v1/activity?day=2026-12-11",
			[]string{"owner", "admin", "analyst", "auditor", "approver", "deployer"}},
		{"plan change", "POST", "/api/v1/billing/plan", []string{"owner"}},
	}
}

var authzPrincipals = map[string]string{
	"owner":    "token-a-owner",
	"admin":    "token-a",
	"analyst":  "token-a-analyst",
	"auditor":  "token-a-auditor",
	"approver": "token-a-approver",
	"deployer": "token-a-deployer",
}

// The legacy-equivalence test: built-in roles keep exactly their previous
// access on every converted route, and the two custom-role analysts gain
// exactly one permission each.
func TestConvertedGuardsAdmitExactlyTheLegacyRolesPlusCustomGrants(t *testing.T) {
	az := newAuthzFixture(t)
	az.createRole(t, "patch-approver", "patch.approve")
	az.createRole(t, "patch-deployer", "patch.deploy")
	az.assign(t, "approver", "patch-approver")
	az.assign(t, "deployer", "patch-deployer")

	for _, route := range authzRoutes() {
		for name, token := range authzPrincipals {
			rec := az.sendJSON(t, route.method, route.path, token, map[string]any{})
			want := slices.Contains(route.allowed, name)
			if got := guardAllows(rec.Code); got != want {
				t.Errorf("%s as %s: status %d, guard allowed = %v, want %v", route.name, name, rec.Code, got, want)
			}
		}
	}
}

func TestPatchApproveAloneCannotDeployAndViceVersa(t *testing.T) {
	az := newAuthzFixture(t)
	az.createRole(t, "patch-approver", "patch.approve")
	az.createRole(t, "patch-deployer", "patch.deploy")
	az.assign(t, "approver", "patch-approver")
	az.assign(t, "deployer", "patch-deployer")

	if rec := az.sendJSON(t, "POST", "/api/v1/patch/deployments", "token-a-approver", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("an approver creating a deployment = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, "POST", "/api/v1/patch/deployments/d1/approve", "token-a-deployer", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("a deployer approving a deployment = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, "POST", "/api/v1/patch/deployments/d1/install", "token-a-approver", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("an approver installing now = %d, want 403", rec.Code)
	}
}

func TestRemovingAnAssignmentOrARoleTakesEffectOnTheNextRequest(t *testing.T) {
	az := newAuthzFixture(t)
	approve := func() int {
		return az.sendJSON(t, "POST", "/api/v1/patch/deployments/d1/approve", "token-a-approver", map[string]any{}).Code
	}
	if approve() != http.StatusForbidden {
		t.Fatal("an analyst with no custom role approved a deployment")
	}
	az.createRole(t, "patch-approver", "patch.approve")
	az.assign(t, "approver", "patch-approver")
	if !guardAllows(approve()) {
		t.Fatal("the assignment did not take effect")
	}
	az.assign(t, "approver") // no roles
	if got := approve(); got != http.StatusForbidden {
		t.Errorf("after removing the assignment = %d, want 403 on the very next request", got)
	}

	// A role deleted while assigned leaves its holders with nothing from it.
	az.assign(t, "approver", "patch-approver")
	if !guardAllows(approve()) {
		t.Fatal("re-assignment did not take effect")
	}
	if rec := az.do(t, http.MethodDelete, "/api/v1/rbac/roles/patch-approver", "token-a-owner"); rec.Code != http.StatusOK {
		t.Fatalf("delete role: %d %s", rec.Code, rec.Body)
	}
	if got := approve(); got != http.StatusForbidden {
		t.Errorf("after deleting the role = %d, want 403", got)
	}
}

func TestRoleAdministrationIsDenyByDefault(t *testing.T) {
	az := newAuthzFixture(t)

	post := func(token string, body map[string]any) int {
		return az.sendJSON(t, http.MethodPost, "/api/v1/rbac/roles", token, body).Code
	}
	// Only rbac.manage (the owner) may mutate; admin, analyst and auditor may not.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if got := post(token, map[string]any{"name": "ok-role", "permissions": []string{"patch.approve"}}); got != http.StatusForbidden {
			t.Errorf("%s creating a role = %d, want 403", token, got)
		}
	}
	// A string outside the catalogue is refused at creation.
	if got := post("token-a-owner", map[string]any{"name": "bogus", "permissions": []string{"patch.nuke"}}); got != http.StatusBadRequest {
		t.Errorf("a role with an unknown permission = %d, want 400", got)
	}
	if got := post("token-a-owner", map[string]any{"name": "empty", "permissions": []string{}}); got != http.StatusBadRequest {
		t.Errorf("a role with no permissions = %d, want 400", got)
	}
	// Built-in names can never be defined as custom roles.
	for _, name := range []string{"owner", "admin", "analyst", "auditor"} {
		if got := post("token-a-owner", map[string]any{"name": name, "permissions": []string{"patch.approve"}}); got != http.StatusBadRequest {
			t.Errorf("a custom role named %s = %d, want 400", name, got)
		}
	}
	// The owner cannot grant what the owner does not hold (breakglass.request
	// is for analysts), so rbac.manage never mints access its holder lacks.
	if got := post("token-a-owner", map[string]any{"name": "sneaky", "permissions": []string{"breakglass.request"}}); got != http.StatusBadRequest {
		t.Errorf("granting a permission the caller lacks = %d, want 400", got)
	}
	if got := post("token-a-owner", map[string]any{"name": "good-role", "permissions": []string{"patch.approve"}}); got != http.StatusCreated {
		t.Errorf("a valid role = %d, want 201", got)
	}
	if got := post("token-a-owner", map[string]any{"name": "good-role", "permissions": []string{"patch.approve"}}); got != http.StatusConflict {
		t.Errorf("a duplicate role = %d, want 409", got)
	}

	// Reads: owner/admin only; the catalogue itself is open to any signed-in role.
	if rec := az.do(t, http.MethodGet, "/api/v1/rbac/roles", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("admin listing roles = %d, want 200", rec.Code)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/rbac/roles", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst listing roles = %d, want 403", rec.Code)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/rbac/permissions", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor reading the catalogue = %d, want 200", rec.Code)
	}
	// Assigning needs rbac.manage and an existing role.
	id := az.ids["approver"].String()
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+id+"/roles", "token-a", map[string]any{"roles": []string{"good-role"}}); rec.Code != http.StatusForbidden {
		t.Errorf("admin assigning a role = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+id+"/roles", "token-a-owner", map[string]any{"roles": []string{"ghost"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("assigning an undefined role = %d, want 400", rec.Code)
	}
}
