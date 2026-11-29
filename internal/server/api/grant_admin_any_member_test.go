package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Round-4 decision (2026-11-29): the Owner/Admin second-person gate
// (role.grant_admin) is on by default, and the second person is ANY other
// active human console member of the workspace -- never the requester, never
// the person being promoted, never a token or a service account.

// unpinGrantAdmin removes the fixture's explicit direct setting, so the
// tenant reads the default.
func unpinGrantAdmin(t *testing.T, f *fixture, tenantID uuid.UUID) {
	t.Helper()
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`delete from change_approval_settings where tenant_id = $1 and action = $2`,
		tenantID, store.ChangeActionRoleGrantAdmin); err != nil {
		t.Fatal(err)
	}
}

func TestTheOwnerAdminGateIsOnByDefault(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	unpinGrantAdmin(t, f, f.tenantA.ID)

	settings := decode(t, f.do(t, http.MethodGet, changeBackend+"/settings", "token-a").Body)["settings"].(map[string]any)
	if settings[store.ChangeActionRoleGrantAdmin] != store.ChangeModeTwoPerson {
		t.Fatalf("role.grant_admin with no setting = %v, want two_person", settings[store.ChangeActionRoleGrantAdmin])
	}
	// Every other action still applies directly by default.
	if settings[store.ChangeActionRetention] != store.ChangeModeDirect {
		t.Errorf("retention.change with no setting = %v, want direct", settings[store.ChangeActionRetention])
	}
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a-owner",
		map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("making an analyst an Admin with no setting = %d %s, want 202", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "another member of this workspace") {
		t.Errorf("held message = %s, want it to say another member approves", rec.Body)
	}
	if f.userIn(t, "deployer@alpha.example").Role != "analyst" {
		t.Fatal("the grant applied before anyone approved it")
	}
}

func TestAnAnalystOrAuditorCanApproveAnAdminGrant(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	unpinGrantAdmin(t, f, f.tenantA.ID)

	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a-owner",
		map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())

	// The queue offers Approve to an analyst and to an auditor alike.
	for _, token := range []string{"token-a-approver", "token-a-auditor", "token-a"} {
		if v := pendingView(t, f, token, id); v["may_approve"] != true {
			t.Errorf("%s's view = %v, want may_approve", token, v)
		}
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-approver", map[string]any{"note": "checked with HR"})
	if rec.Code != http.StatusOK {
		t.Fatalf("an analyst approving = %d %s, want 200", rec.Code, rec.Body)
	}
	if role := f.userIn(t, "deployer@alpha.example").Role; role != "admin" {
		t.Fatalf("role after an analyst's approval = %s, want admin", role)
	}
	a, _ := f.env.DB.GetChangeApproval(t.Context(), f.tenantA.ID, mustUUID(t, id))
	if a.Status != store.ChangeStatusApproved || a.DecidedByEmail != "approver@alpha.example" {
		t.Errorf("approval = %s by %s, want approved by the analyst", a.Status, a.DecidedByEmail)
	}
}

func TestTheRequesterCannotApproveTheirOwnAdminGrant(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	unpinGrantAdmin(t, f, f.tenantA.ID)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a-owner",
		map[string]any{"role": "admin"})
	id := approvalID(t, rec, rec.Body.Bytes())
	if v := pendingView(t, f, "token-a-owner", id); v["may_approve"] != false {
		t.Errorf("requester's view = %v, want may_approve false", v)
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("the requester approving = %d %s, want 403", rec.Code, rec.Body)
	}
	if f.userIn(t, "deployer@alpha.example").Role != "analyst" {
		t.Fatal("the requester's own approval applied the grant")
	}
}

func TestThePersonBeingPromotedCannotApproveOrDecideAsATarget(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	unpinGrantAdmin(t, f, f.tenantA.ID)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a-owner",
		map[string]any{"role": "admin"})
	id := approvalID(t, rec, rec.Body.Bytes())
	v := pendingView(t, f, "token-a-deployer", id)
	if v["may_approve"] != false || !strings.Contains(v["why_not_approve"].(string), "make you an Owner or Admin") {
		t.Errorf("the target's view = %v", v)
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-deployer", map[string]any{})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "cannot_approve" {
		t.Fatalf("the target approving = %d %s, want 403 cannot_approve", rec.Code, rec.Body)
	}
	if f.userIn(t, "deployer@alpha.example").Role != "analyst" {
		t.Fatal("the target promoted themselves")
	}
}

// A service account is never the second person, even signed in somehow as
// a principal without a token id.
func TestAServiceAccountCannotApproveAnAdminGrant(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	unpinGrantAdmin(t, f, f.tenantA.ID)
	ctx := context.Background()
	owner, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "own@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-own"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	sa, err := f.env.DB.EnsureAPIKeyAccount(ctx, f.tenantA.ID, "robot", "robot@api-keys.invalid", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-robot"] = tenancy.Principal{UserID: sa.ID, TenantID: f.tenantA.ID, Email: "robot@api-keys.invalid", Role: "analyst"}

	analyst := f.userIn(t, "analyst@alpha.example")
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+analyst.ID.String(), "token-own", map[string]any{"role": "admin"})
	id := approvalID(t, rec, rec.Body.Bytes())
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-robot", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a service account approving = %d %s, want 403", rec.Code, rec.Body)
	}
}

// The case the default would otherwise lock out: a new workspace with one
// owner invites its first admin, and another member -- an analyst it invited
// first -- approves it.
func TestASingleOwnerWorkspaceAddsItsFirstAdminApprovedByAnotherMember(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	ctx := context.Background()
	ws := f.env.NewTenant(t, "solo-co") // no setting: the default
	owner, err := f.env.DB.CreateUser(ctx, store.User{TenantID: ws.ID, Email: "founder@solo.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	analyst, err := f.env.DB.CreateUser(ctx, store.User{TenantID: ws.ID, Email: "first-hire@solo.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-solo-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: ws.ID, Email: owner.Email, Role: "owner"}
	verifier["token-solo-analyst"] = tenancy.Principal{UserID: analyst.ID, TenantID: ws.ID, Email: analyst.Email, Role: "analyst"}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/invitations", "token-solo-owner",
		map[string]any{"emails": []string{"cto@solo.example"}, "role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("inviting the first admin = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())

	// The held invitation shows as waiting on the invitations list, so the
	// Members page keeps a trace of it after the notice is gone.
	list := f.sendJSON(t, http.MethodGet, "/api/v1/invitations", "token-solo-owner", nil)
	if list.Code != http.StatusOK {
		t.Fatalf("list invitations = %d %s", list.Code, list.Body)
	}
	var listed struct {
		Pending []struct {
			ApprovalID string   `json:"approval_id"`
			Emails     []string `json:"emails"`
			Role       string   `json:"role"`
		} `json:"pending"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Pending) != 1 || listed.Pending[0].ApprovalID != id || listed.Pending[0].Role != "admin" ||
		len(listed.Pending[0].Emails) != 1 || listed.Pending[0].Emails[0] != "cto@solo.example" {
		t.Errorf("pending invitations = %+v, want the held cto@ admin invite", listed.Pending)
	}

	// The analyst is told it waits for them: nobody else could approve.
	deadline := time.Now().Add(3 * time.Second)
	var told int
	for time.Now().Before(deadline) {
		if err := f.env.AdminConn(t).QueryRow(ctx, `select count(*) from notifications
			where tenant_id = $1 and user_id = $2 and kind = 'change_approval.requested'`, ws.ID, analyst.ID).Scan(&told); err != nil {
			t.Fatal(err)
		}
		if told > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if told == 0 {
		t.Error("the only other member was not told the request waits")
	}

	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-solo-analyst", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("the analyst approving = %d %s, want 200", rec.Code, rec.Body)
	}
	var role string
	if err := f.env.AdminConn(t).QueryRow(ctx, `select role from invitations
		where tenant_id = $1 and email = 'cto@solo.example'`, ws.ID).Scan(&role); err != nil {
		t.Fatalf("no invitation after the approval: %v", err)
	}
	if role != "admin" {
		t.Errorf("invitation role = %s, want admin", role)
	}
}

/* --- H4 / M-8 / CA-2: lowering a gate --------------------------------------- */

func TestLoweringAGateNeedsAReasonOnTheRecord(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")

	rec := az.sendJSON(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": "retention.change", "mode": "direct"})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("lowering with no reason = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	rec = az.sendJSONWith(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": "retention.change", "mode": "direct"}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("lowering with a reason = %d %s", rec.Code, rec.Body)
	}
	rows := az.auditActions(t, az.tenantA.ID, "change_approval.configure")
	var found bool
	for _, row := range rows {
		var d map[string]any
		_ = json.Unmarshal(row.Detail, &d)
		if d["to"] == "direct" && d["reason"] == goodReason {
			found = true
		}
	}
	if !found {
		t.Errorf("no change_approval.configure row carrying the reason among %d rows", len(rows))
	}
	// Raising it again asks for nothing.
	setChangeMode(t, az.fixture, "retention.change", "two_person")
}

func TestLoweringAGateFromTheConsoleNeedsAFreshFactor(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, "retention.change", "two_person")
	body := map[string]any{"action": "retention.change", "mode": "direct"}

	// An owner's session with no factor proved: refused, even with a reason.
	plain := az.sessionFor(t, az.owner(t))
	rec := az.idReq(t, http.MethodPut, changeBackend+"/settings", plain, body, reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("lowering without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	settings := decode(t, az.do(t, http.MethodGet, changeBackend+"/settings", "token-a").Body)["settings"].(map[string]any)
	if settings["retention.change"] != "two_person" {
		t.Fatalf("the gate is %v after a refused lowering", settings["retention.change"])
	}
	// With a fresh factor and a reason: lowered, and the step-up is on the row.
	rec = az.idReq(t, http.MethodPut, changeBackend+"/settings", az.ssoSession(t), body, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("lowering with step-up = %d %s", rec.Code, rec.Body)
	}
	rows := az.auditActions(t, az.tenantA.ID, "change_approval.configure")
	if len(rows) == 0 {
		t.Fatal("no configure row")
	}
	var d map[string]any
	_ = json.Unmarshal(rows[0].Detail, &d)
	if d["reason"] != goodReason || d["step_up"] == nil {
		t.Errorf("configure row detail = %v, want the reason and the step-up", d)
	}
}

func TestLooseningAnApprovalRuleNeedsAReason(t *testing.T) {
	az := newAuthzFixture(t)
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"security_locked": true}); rec.Code != http.StatusOK {
		t.Fatalf("lock = %d %s", rec.Code, rec.Body)
	}
	rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a-owner", map[string]any{"security_locked": false})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("unlock with no reason = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	rec = az.sendJSONWith(t, http.MethodPut, changeBackend+"/policy", "token-a-owner",
		map[string]any{"security_locked": false}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("unlock with a reason = %d %s", rec.Code, rec.Body)
	}
	rows := az.auditActions(t, az.tenantA.ID, "change_approval.policy")
	var d map[string]any
	_ = json.Unmarshal(rows[0].Detail, &d)
	if d["reason"] != goodReason {
		t.Errorf("policy row detail = %v, want the reason", d)
	}
}

/* --- M-6: a held custom-role assignment is a delta ---------------------------- */

func TestAnApprovedRoleAssignmentKeepsARoleGivenWhileItWaited(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	az.createRole(t, "power", "rbac.manage")
	az.createRole(t, "helper", "export.read")
	deployer := az.ids["deployer"].String()

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+deployer+"/roles", "token-a-owner",
		map[string]any{"roles": []string{"power"}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("admin-level custom role = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	// Meanwhile, an ordinary role is given directly.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+deployer+"/roles", "token-a-owner",
		map[string]any{"roles": []string{"helper"}}); rec.Code != http.StatusOK {
		t.Fatalf("ordinary role = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-approver", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	got := userCustomRoles(t, f, deployer)
	if strings.Join(got, ",") != "helper,power" {
		t.Errorf("custom roles after the approval = %v, want helper and power (the role given meanwhile kept)", got)
	}
}

func TestAnApprovedRoleEditKeepsAPermissionAddedWhileItWaited(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	az.createRole(t, "helper", "export.read")
	az.assign(t, "deployer", "helper")

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/roles/helper", "token-a-owner",
		map[string]any{"permissions": []string{"export.read", "rbac.manage"}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("widening the role = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	// A holder of the role is being promoted by it, so cannot approve.
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-deployer", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("a holder approving = %d, want 403", rec.Code)
	}
	// Meanwhile an ordinary permission is added directly.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/roles/helper", "token-a-owner",
		map[string]any{"permissions": []string{"export.read", "incident.triage"}}); rec.Code != http.StatusOK {
		t.Fatalf("ordinary edit = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-approver", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	role, err := f.env.DB.GetRBACRole(context.Background(), f.tenantA.ID, "helper")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(role.Permissions, ",") != "export.read,incident.triage,rbac.manage" {
		t.Errorf("permissions after the approval = %v, want the one added meanwhile kept", role.Permissions)
	}
}

// Runtime elevation: a SCIM push that would make someone an Admin is held,
// and an analyst -- not an administrator -- can release it. It applies with
// the identity-provider mapping's authority, and the audit row says so.
func TestAnAnalystCanReleaseAHeldSCIMElevation(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("riya.k@alpha.example", "admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id, _ := f.newestGrant(t, "user.role")
	if v := pendingView(t, f, "token-a-approver", id); v["may_approve"] != true {
		t.Fatalf("analyst's view = %v, want may_approve", v)
	}
	approve(t, f, id, "token-a-approver")
	if f.userIn(t, "riya.k@alpha.example").Role != "admin" {
		t.Fatal("after an analyst's approval the SCIM admin is not an admin")
	}
	rows := f.auditActions(t, f.tenantA.ID, "user.role_change")
	if len(rows) == 0 {
		t.Fatal("no role change row")
	}
	var d map[string]any
	_ = json.Unmarshal(rows[0].Detail, &d)
	if d["approved_by"] != "approver@alpha.example" || d["applied_with_authority_of"] != "the SCIM role mapping" {
		t.Errorf("role change detail = %v", d)
	}
}

// M-5: a held custom-role grant or edit is listed with the roles, so the
// Roles page can mark it after a reload.
func TestTheRolesListCarriesWaitingCustomRoleGrants(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	az.createRole(t, "power", "rbac.manage")
	az.createRole(t, "helper", "export.read")
	az.assign(t, "approver", "helper")
	deployer := az.ids["deployer"].String()
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/users/"+deployer+"/roles", "token-a-owner",
		map[string]any{"roles": []string{"power"}}); rec.Code != http.StatusAccepted {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rbac/roles/helper", "token-a-owner",
		map[string]any{"permissions": []string{"export.read", "rbac.manage"}}); rec.Code != http.StatusAccepted {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/rbac/roles", "token-a-owner").Body)
	pending, _ := body["pending"].([]any)
	var assign, edit bool
	for _, raw := range pending {
		g := raw.(map[string]any)
		switch g["route"] {
		case "rbac.user_roles":
			roles, _ := g["roles"].([]any)
			assign = g["user_id"] == deployer && len(roles) == 1 && roles[0] == "power"
		case "rbac.role_update":
			edit = g["role_name"] == "helper"
		}
	}
	if !assign || !edit {
		t.Errorf("pending = %v, want the held assignment and the held edit", pending)
	}
	// Each role carries how many members hold it directly, so a delete can
	// say who loses it: helper is held by the approver, power by nobody yet.
	holders := map[string]any{}
	for _, raw := range body["roles"].([]any) {
		role := raw.(map[string]any)
		holders[role["name"].(string)] = role["holders"]
	}
	if holders["helper"] != float64(1) || holders["power"] != float64(0) {
		t.Errorf("holders = %v, want helper 1 and power 0", holders)
	}
}

// M-7: an Owner or Admin reads the SCIM groups and their role mappings with
// their own session; an analyst does not.
func TestAdminsReadSCIMGroupsWithTheirSession(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	if rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token,
		scimGroup("Auditors", nil, map[string]any{"role": "auditor"})); rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/scim-groups", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin reading groups = %d %s", rec.Code, rec.Body)
	}
	res, _ := decode(t, rec.Body)["Resources"].([]any)
	if len(res) != 1 || res[0].(map[string]any)["displayName"] != "Auditors" {
		t.Fatalf("groups = %v", res)
	}
	ext, _ := res[0].(map[string]any)["urn:dssone:params:scim:schemas:extension:2.0:Group"].(map[string]any)
	if ext["role"] != "auditor" {
		t.Errorf("mapping = %v, want auditor", ext)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/scim-groups", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst reading groups = %d, want 403", rec.Code)
	}
}
