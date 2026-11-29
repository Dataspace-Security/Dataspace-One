package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// pendingView is one queue row as the caller reads it.
func pendingView(t *testing.T, f *fixture, token, id string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, changeBackend+"?status=pending", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("queue as %s = %d %s", token, rec.Code, rec.Body)
	}
	for _, a := range decode(t, rec.Body)["approvals"].([]any) {
		if row := a.(map[string]any); row["id"] == id {
			return row
		}
	}
	t.Fatalf("request %s not in %s's queue", id, token)
	return nil
}

// Govern/Admin live test N6: an Owner grant said "a second Owner or Admin"
// could approve it, but it replayed as the approver, so an Admin's approval
// failed as approved_apply_failed and a single-owner workspace could never
// add a second Owner. A console grant now applies with the requester's
// authority, checked again at apply time; the approver is a different human
// Owner or Admin with step-up.
func TestAnAdminCanApproveTheOnlyOwnersRequestForASecondOwner(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), "token-a-owner",
		map[string]any{"role": "owner"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner grant = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())

	// The queue offers Approve to the admin, not to the owner who asked.
	if v := pendingView(t, f, "token-a", id); v["may_approve"] != true {
		t.Errorf("admin's view = %v, want may_approve", v)
	}
	if v := pendingView(t, f, "token-a-owner", id); v["may_approve"] != false || !strings.Contains(v["why_not_approve"].(string), "your own request") {
		t.Errorf("requester's view = %v, want may_approve false (own request)", v)
	}
	// D3: the console says whose authority it applies with.
	if v := pendingView(t, f, "token-a", id); v["applies_with"] != "requester" {
		t.Errorf("applies_with = %v, want requester", v["applies_with"])
	}

	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin approving the owner's request = %d %s, want 200", rec.Code, rec.Body)
	}
	if role := f.memberRow(t, "approver@alpha.example")["role"]; role != "owner" {
		t.Fatalf("role after approval = %v, want owner", role)
	}
	a, _ := f.env.DB.GetChangeApproval(t.Context(), f.tenantA.ID, mustUUID(t, id))
	if a.Status != store.ChangeStatusApproved {
		t.Errorf("status = %s, want approved (not approved_apply_failed)", a.Status)
	}
	// D3: the role change is attributed to the requester whose authority it
	// ran with, and names the approver beside it.
	rows := f.auditActions(t, f.tenantA.ID, "user.role_change")
	if len(rows) == 0 {
		t.Fatal("no user.role_change audit row")
	}
	row := rows[0]
	var detail map[string]any
	if err := json.Unmarshal(row.Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if row.ActorEmail != a.RequestedByEmail || detail["applied_with_authority_of"] != a.RequestedByEmail ||
		detail["requested_by"] != a.RequestedByEmail || detail["approved_by"] != a.DecidedByEmail ||
		detail["change_approval"] != id || a.DecidedByEmail == a.RequestedByEmail {
		t.Errorf("audit row actor %s, detail %v; want requester %s's authority, approved by %s",
			row.ActorEmail, detail, a.RequestedByEmail, a.DecidedByEmail)
	}
}

// The person a grant would elevate never approves it, even holding the
// permission to.
func TestThePersonAGrantElevatesCannotApproveIt(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	admin := f.userIn(t, "admin@alpha.example") // token-a
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+admin.ID.String(), "token-a-owner", map[string]any{"role": "owner"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner grant for the admin = %d %s", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	if v := pendingView(t, f, "token-a", id); v["may_approve"] != false || !strings.Contains(v["why_not_approve"].(string), "make you an Owner") {
		t.Errorf("the elevated admin's view = %v", v)
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "cannot_approve" {
		t.Fatalf("the elevated person approving = %d %s, want 403 cannot_approve", rec.Code, rec.Body)
	}
	if f.userIn(t, "admin@alpha.example").Role != "admin" {
		t.Fatal("the admin was made an owner by their own approval")
	}
}

// A requester who no longer holds the role needed cannot have the change
// applied on their authority: refused before anything is decided.
func TestAGrantWhoseRequesterLostTheRoleCannotBeApproved(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), "token-a-owner", map[string]any{"role": "owner"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner grant = %d %s", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	if _, err := f.env.AdminConn(t).Exec(context.Background(), `update users set role = 'admin' where id = $1`, az.ids["owner"]); err != nil {
		t.Fatal(err)
	}
	if v := pendingView(t, f, "token-a", id); v["may_approve"] != false || !strings.Contains(v["why_not_approve"].(string), "no longer holds") {
		t.Errorf("view after the requester's demotion = %v", v)
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "no longer holds") {
		t.Fatalf("approve = %d %s, want 403 (requester no longer an owner)", rec.Code, rec.Body)
	}
	if a, _ := f.env.DB.GetChangeApproval(t.Context(), f.tenantA.ID, mustUUID(t, id)); a.Status != store.ChangeStatusPending {
		t.Errorf("status = %s, want still pending", a.Status)
	}
}

// A change that fails at apply says so once, not "approved, but … approved,
// but …".
func TestAFailedApplySaysWhyOnce(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a-owner", map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	// The person leaves before it is approved: the replay finds no one.
	if _, err := f.env.AdminConn(t).Exec(context.Background(), `update users set removed_at = now() where id = $1`, az.ids["deployer"]); err != nil {
		t.Fatal(err)
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("approve = %d %s, want 502 (apply failed)", rec.Code, rec.Body)
	}
	if n := strings.Count(strings.ToLower(rec.Body.String()), "approved, but"); n != 1 {
		t.Errorf("the apply failure says \"approved, but\" %d times: %s", n, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "changeapproval:") {
		t.Errorf("the apply failure leaks the package prefix: %s", rec.Body)
	}
}
