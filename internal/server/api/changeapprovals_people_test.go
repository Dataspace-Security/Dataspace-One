package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// NEW-H1 (final review 2): with role.grant_admin two-person, one admin asked
// to make someone an Admin and approved it with a token they minted on an
// existing admin service account (the SCIM key's account, say): 200, and the
// person was an Admin with no second human. A token is never the second
// person, for any kind of change and for a deny as much as an approve.
func TestAChangeIsNeverDecidedWithAServiceAccountToken(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	_, saToken := f.createServiceAccount(t, "scim-bot@alpha.example", "admin")
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), "token-a",
		map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("role change = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())

	for _, verb := range []string{"approve", "deny"} {
		rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/"+verb, saToken, map[string]any{})
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "human_decision_required" {
			t.Fatalf("%s with a service-account token = %d %s, want 403 human_decision_required", verb, rec.Code, rec.Body)
		}
	}
	if role := f.memberRow(t, "approver@alpha.example")["role"]; role != "analyst" {
		t.Fatalf("approver's role = %v after token decisions, want analyst", role)
	}
	a, err := f.env.DB.GetChangeApproval(context.Background(), f.tenantA.ID, uuid.MustParse(id))
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != store.ChangeStatusPending {
		t.Fatalf("status = %s after token decisions, want pending", a.Status)
	}
	if n := len(az.auditDetails(t, "authz.denied")); n < 2 {
		t.Errorf("authz.denied rows = %d, want one per refused token decision", n)
	}

	// A second person signed in, with a fresh factor and a reason, may.
	plain := az.sessionFor(t, az.owner(t))
	rec = az.idReq(t, http.MethodPost, changeBackend+"/"+id+"/approve", plain, map[string]any{}, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("approve an Admin grant without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	rec = az.idReq(t, http.MethodPost, changeBackend+"/"+id+"/approve", az.ssoSession(t), map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve by a second person with step-up = %d %s, want 200", rec.Code, rec.Body)
	}
	if role := f.memberRow(t, "approver@alpha.example")["role"]; role != "admin" {
		t.Fatalf("approver's role = %v after the approval, want admin", role)
	}
}

// A request filed with a token is the token minter's: the minter cannot be
// the one who approves it.
func TestTheMinterOfTheTokenThatFiledAChangeCannotApproveIt(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	// createServiceAccount mints the token as token-a's admin.
	_, saToken := f.createServiceAccount(t, "ops-bot@alpha.example", "admin")
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), saToken,
		map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("role change with the token = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())

	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cannot decide your own request") {
		t.Fatalf("the minter approving = %d %s, want 403 self-approval", rec.Code, rec.Body)
	}
	if role := f.memberRow(t, "approver@alpha.example")["role"]; role != "analyst" {
		t.Fatalf("approver's role = %v, want analyst", role)
	}

	// Someone else, signed in with step-up, may.
	rec = az.idReq(t, http.MethodPost, changeBackend+"/"+id+"/approve", az.ssoSession(t), map[string]any{}, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve by a second person = %d %s, want 200", rec.Code, rec.Body)
	}
}

// The schema holds the rule too: no row may be decided by the person behind
// it (0240), whatever the Go code does.
func TestTheSchemaRefusesADecisionByThePersonBehindTheRequest(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	_, saToken := f.createServiceAccount(t, "ops2-bot@alpha.example", "admin")
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), saToken,
		map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("role change with the token = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	_, err := f.env.AdminConn(t).Exec(context.Background(), `
		update change_approvals set decided_by = requested_by_human, status = 'approved', decided_at = now()
		where tenant_id = $1 and id = $2`, f.tenantA.ID, id)
	if err == nil || !strings.Contains(err.Error(), "no_self_approval_human") {
		t.Fatalf("deciding as the minter in SQL: err = %v, want the no_self_approval_human check", err)
	}
}
