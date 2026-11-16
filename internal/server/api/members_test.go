package api_test

import (
	"net/http"
	"testing"
)

// Member management: the write side of GET /api/v1/users. See members.go
// for the four rules these tests pin down.

// userByEmail reads one row of GET /api/v1/users as the admin sees it.
func (f *fixture) userByEmail(t *testing.T, email string, includeRemoved bool) map[string]any {
	t.Helper()
	path := "/api/v1/users"
	if includeRemoved {
		path += "?include_removed=1"
	}
	rec := f.do(t, http.MethodGet, path, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list users: %d %s", rec.Code, rec.Body)
	}
	users, _ := decode(t, rec.Body)["users"].([]any)
	for _, u := range users {
		row := u.(map[string]any)
		if row["email"] == email {
			return row
		}
	}
	return nil
}

func TestChangeRoleRecordsOldAndNew(t *testing.T) {
	f := newFixture(t)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)
	id := analyst["id"].(string)

	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+id, "token-a", map[string]any{"role": "auditor"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false)["role"]; got != "auditor" {
		t.Errorf("role after change = %v, want auditor", got)
	}
	detail := f.lastAuditDetail(t, "user.role_change")
	if detail["old"] != "analyst" || detail["new"] != "auditor" || detail["email"] != "analyst@alpha.example" {
		t.Errorf("audit detail = %v", detail)
	}
}

func TestChangeRoleRules(t *testing.T) {
	f, owner := newMembersFixture(t)
	admin := f.userByEmail(t, "admin@alpha.example", false)["id"].(string)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)
	saID, _ := f.createServiceAccount(t, "bot@alpha.example", "analyst")

	cases := []struct {
		name  string
		token string
		id    string
		role  string
		want  int
	}{
		{"your own role", "token-a", admin, "owner", http.StatusBadRequest},
		{"admin grants owner", "token-a", analyst, "owner", http.StatusForbidden},
		{"admin removes owner", "token-a", owner.ID.String(), "admin", http.StatusForbidden},
		{"owner grants owner", "token-a-owner", analyst, "owner", http.StatusOK},
		{"unknown role", "token-a", analyst, "root", http.StatusBadRequest},
		{"service account", "token-a", saID, "auditor", http.StatusNotFound},
		{"analyst changes a role", "token-a-analyst", analyst, "auditor", http.StatusForbidden},
		{"auditor changes a role", "token-a-auditor", analyst, "auditor", http.StatusForbidden},
		{"other tenant", "token-b", analyst, "auditor", http.StatusNotFound},
		{"no credentials", "", analyst, "auditor", http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+c.id, c.token, map[string]any{"role": c.role})
			if rec.Code != c.want {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, c.want, rec.Body)
			}
		})
	}
	// Exactly one of the cases above changed anything.
	if n := f.countAudit(t, "user.role_change"); n != 1 {
		t.Errorf("user.role_change audit rows = %d, want 1", n)
	}
}

// TestTheLastOwnerIsProtected reaches the guard the only way the stub
// verifier allows. The principal's role is what the owner-only checks read
// and it is fixed per token; the target's role is read from the row. So:
// promote the analyst to owner, then demote owner@'s *row* directly, which
// leaves the analyst as the sole owner while token-a-owner still acts as
// one -- exactly the state of a real owner who was just demoted by a
// colleague and whose next request re-reads the row.
func TestTheLastOwnerIsProtected(t *testing.T) {
	f, owner := newMembersFixture(t)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)
	if rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+analyst, "token-a-owner", map[string]any{"role": "owner"}); rec.Code != http.StatusOK {
		t.Fatalf("promote: %d %s", rec.Code, rec.Body)
	}
	// Two owners: demoting one of them is fine.
	if rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+analyst, "token-a-owner", map[string]any{"role": "admin"}); rec.Code != http.StatusOK {
		t.Fatalf("demote with two owners: %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+analyst, "token-a-owner", map[string]any{"role": "owner"}); rec.Code != http.StatusOK {
		t.Fatalf("re-promote: %d %s", rec.Code, rec.Body)
	}
	if err := f.env.DB.SetUserRole(t.Context(), f.tenantA.ID, owner.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.env.DB.CountOwners(t.Context(), f.tenantA.ID); n != 1 {
		t.Fatalf("owners = %d, want 1", n)
	}

	for _, attempt := range []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{"demote", http.MethodPatch, "/api/v1/users/" + analyst, map[string]any{"role": "admin"}},
		{"suspend", http.MethodPost, "/api/v1/users/" + analyst + "/suspend", map[string]any{"reason": "test"}},
		{"remove", http.MethodDelete, "/api/v1/users/" + analyst, map[string]any{"reason": "test"}},
	} {
		rec := f.sendJSON(t, attempt.method, attempt.path, "token-a-owner", attempt.body)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s of the last owner = %d, want 409 (%s)", attempt.name, rec.Code, rec.Body)
		}
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false); got["role"] != "owner" || got["disabled"] != false {
		t.Errorf("the last owner was changed: %v", got)
	}
	// Ending their sessions is not taking them out of circulation.
	if rec := f.postJSON(t, "/api/v1/users/"+analyst+"/sessions/revoke", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Errorf("revoking the last owner's sessions = %d, want 200", rec.Code)
	}
}

func TestSuspendEndsSessionsAndReinstateRestores(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a-analyst")
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("analyst session before suspend = %d", rec.Code)
	}
	id := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)

	rec := f.postJSON(t, "/api/v1/users/"+id+"/suspend", "token-a", map[string]any{"reason": "left the team"})
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["sessions_ended"]; got != float64(1) {
		t.Errorf("sessions_ended = %v, want 1", got)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("suspended analyst's session still works: %d", rec.Code)
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false); got["disabled"] != true {
		t.Errorf("row after suspend = %v", got)
	}
	detail := f.lastAuditDetail(t, "user.suspend")
	if detail["reason"] != "left the team" || detail["email"] != "analyst@alpha.example" {
		t.Errorf("suspend audit detail = %v", detail)
	}

	rec = f.postJSON(t, "/api/v1/users/"+id+"/reinstate", "token-a", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("reinstate: %d %s", rec.Code, rec.Body)
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false); got["disabled"] != false {
		t.Errorf("row after reinstate = %v", got)
	}
	if f.countAudit(t, "user.reinstate") != 1 {
		t.Error("no user.reinstate audit row")
	}
	// Suspension ended the session, not the account: a fresh sign-in works.
	f.signIn(t, "token-a-analyst")
}

func TestSuspendRules(t *testing.T) {
	f, owner := newMembersFixture(t)
	admin := f.userByEmail(t, "admin@alpha.example", false)["id"].(string)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)

	cases := []struct {
		name  string
		token string
		id    string
		body  map[string]any
		want  int
	}{
		{"no reason", "token-a", analyst, map[string]any{"reason": "  "}, http.StatusBadRequest},
		{"yourself", "token-a", admin, map[string]any{"reason": "x"}, http.StatusBadRequest},
		{"admin suspends owner", "token-a", owner.ID.String(), map[string]any{"reason": "x"}, http.StatusForbidden},
		{"analyst", "token-a-analyst", admin, map[string]any{"reason": "x"}, http.StatusForbidden},
		{"other tenant", "token-b", analyst, map[string]any{"reason": "x"}, http.StatusNotFound},
		{"no credentials", "", analyst, map[string]any{"reason": "x"}, http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPost, "/api/v1/users/"+c.id+"/suspend", c.token, c.body)
			if rec.Code != c.want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, c.want, rec.Body)
			}
		})
	}
	if f.countAudit(t, "user.suspend") != 0 {
		t.Error("a refused suspension was audited")
	}
}

func TestRemoveUserKeepsTheRowOutOfTheListAndEndsSessions(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a-analyst")
	id := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)

	rec := f.sendJSON(t, http.MethodDelete, "/api/v1/users/"+id, "token-a", map[string]any{"reason": "contract ended"})
	if rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("removed analyst's session still works: %d", rec.Code)
	}
	if f.userByEmail(t, "analyst@alpha.example", false) != nil {
		t.Error("removed user still in the default list")
	}
	removed := f.userByEmail(t, "analyst@alpha.example", true)
	if removed == nil {
		t.Fatal("removed user absent with include_removed=1 -- the row must survive for the audit log")
	}
	if removed["removed_at"] == nil || removed["disabled"] != true {
		t.Errorf("removed row = %v", removed)
	}
	detail := f.lastAuditDetail(t, "user.remove")
	if detail["reason"] != "contract ended" || detail["email"] != "analyst@alpha.example" || detail["role"] != "analyst" {
		t.Errorf("remove audit detail = %v", detail)
	}
	// Gone means gone from management too: nothing further resolves the id.
	if rec := f.postJSON(t, "/api/v1/users/"+id+"/reinstate", "token-a", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("reinstate of a removed user = %d, want 404", rec.Code)
	}
	// The removal's own audit row still resolves its actor through the
	// users table -- the join the kept row exists for.
	var actorEmail string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select coalesce(u.email, '') from audit_log a
		left join users u on u.tenant_id = a.tenant_id and u.id = a.actor_id
		where a.tenant_id = $1 and a.target_id = $2 and a.action = 'user.remove'`,
		f.tenantA.ID, id).Scan(&actorEmail); err != nil {
		t.Fatal(err)
	}
	if actorEmail != "admin@alpha.example" {
		t.Errorf("audit actor = %q", actorEmail)
	}
}

func TestRemoveUserRules(t *testing.T) {
	f, owner := newMembersFixture(t)
	admin := f.userByEmail(t, "admin@alpha.example", false)["id"].(string)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)

	cases := []struct {
		name  string
		token string
		id    string
		body  map[string]any
		want  int
	}{
		{"no reason", "token-a", analyst, map[string]any{}, http.StatusBadRequest},
		{"yourself", "token-a", admin, map[string]any{"reason": "x"}, http.StatusBadRequest},
		{"admin removes owner", "token-a", owner.ID.String(), map[string]any{"reason": "x"}, http.StatusForbidden},
		{"owner removes self", "token-a-owner", owner.ID.String(), map[string]any{"reason": "x"}, http.StatusBadRequest},
		{"auditor", "token-a-auditor", analyst, map[string]any{"reason": "x"}, http.StatusForbidden},
		{"other tenant", "token-b", analyst, map[string]any{"reason": "x"}, http.StatusNotFound},
		{"no credentials", "", analyst, map[string]any{"reason": "x"}, http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodDelete, "/api/v1/users/"+c.id, c.token, c.body)
			if rec.Code != c.want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, c.want, rec.Body)
			}
		})
	}
	if f.countAudit(t, "user.remove") != 0 {
		t.Error("a refused removal was audited")
	}
}

func TestRevokeUserSessionsEndsThemWithoutTouchingTheAccount(t *testing.T) {
	f := newFixture(t)
	first := f.signIn(t, "token-a-analyst")
	second := f.signIn(t, "token-a-analyst")
	id := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)

	rec := f.postJSON(t, "/api/v1/users/"+id+"/sessions/revoke", "token-a", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke sessions: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["sessions_ended"]; got != float64(2) {
		t.Errorf("sessions_ended = %v, want 2", got)
	}
	for _, c := range []*http.Cookie{first, second} {
		if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", c, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("a revoked session still works: %d", rec.Code)
		}
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false); got["disabled"] != false {
		t.Errorf("revoking sessions changed the account: %v", got)
	}
	if f.countAudit(t, "user.sessions_revoke") != 1 {
		t.Error("no user.sessions_revoke audit row")
	}
	f.signIn(t, "token-a-analyst")

	if rec := f.postJSON(t, "/api/v1/users/"+id+"/sessions/revoke", "token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst revoking sessions = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/users/"+id+"/sessions/revoke", "token-b", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke = %d, want 404", rec.Code)
	}
}

func TestRevokeUserSessionsKeepsAdminsOffOwners(t *testing.T) {
	f, owner := newMembersFixture(t)
	ownerCookie := f.signIn(t, "token-a-owner")
	before := f.countAudit(t, "user.sessions_revoke")

	// An admin does not push the owner out, the same rule as suspend and
	// remove; the refusal is not an attempt and is not audited.
	rec := f.postJSON(t, "/api/v1/users/"+owner.ID.String()+"/sessions/revoke", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin revoking the owner's sessions = %d, want 403 (%s)", rec.Code, rec.Body)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", ownerCookie, ""); rec.Code != http.StatusOK {
		t.Errorf("the owner's session was ended by a refused request: %d", rec.Code)
	}
	if f.countAudit(t, "user.sessions_revoke") != before {
		t.Error("a refused revocation was audited")
	}

	// An owner may, including on themselves.
	rec = f.postJSON(t, "/api/v1/users/"+owner.ID.String()+"/sessions/revoke", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner revoking an owner's sessions = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	if rec := f.withCookie(t, http.MethodGet, "/api/v1/session", ownerCookie, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("the owner's session survived the owner's own revocation: %d", rec.Code)
	}
}

func TestListUsersCarriesLastSeenAndSignInMethod(t *testing.T) {
	f := newFixture(t)
	f.signIn(t, "token-a-analyst")

	analyst := f.userByEmail(t, "analyst@alpha.example", false)
	if _, ok := analyst["last_seen_at"].(string); !ok {
		t.Errorf("analyst who just signed in has no last_seen_at: %v", analyst)
	}
	auditor := f.userByEmail(t, "auditor@alpha.example", false)
	if _, has := auditor["last_seen_at"]; has {
		t.Errorf("never-signed-in auditor has a last_seen_at: %v", auditor)
	}
	if analyst["auth"] != "email_code" {
		t.Errorf("auth = %v, want email_code for a tenant with no identity provider", analyst["auth"])
	}
	if _, has := analyst["removed_at"]; has {
		t.Errorf("current member carries removed_at: %v", analyst)
	}
}

// TestRemovedMemberCanBeInvitedBack: users.email is unique per tenant and
// the removed row is kept for the audit log, so re-inviting the address has
// to bring that row back rather than fail on the constraint -- and the
// returning person is a fresh member at the invited role, nothing more.
func TestRemovedMemberCanBeInvitedBack(t *testing.T) {
	f := newFixture(t)
	id := f.userByEmail(t, "evidence@alpha.example", false)["id"].(string)
	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/users/"+id, "token-a", map[string]any{"reason": "x"}); rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}

	body := f.invite(t, "token-a", "auditor", "evidence@alpha.example")
	if skipped, _ := body["skipped"].([]any); len(skipped) != 0 {
		t.Fatalf("a removed address was skipped as existing: %v", skipped)
	}
	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "evidence@alpha.example",
	})
	sent, _ := f.mailer.last()
	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "evidence@alpha.example", "code": extractCode(t, sent.Body),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}

	back := f.userByEmail(t, "evidence@alpha.example", false)
	if back == nil {
		t.Fatal("returning member not listed")
	}
	if back["id"] != id {
		t.Errorf("returning member got a new id %v, want the kept row %s", back["id"], id)
	}
	if back["role"] != "auditor" || back["disabled"] != false || back["may_view_evidence"] != false {
		t.Errorf("returning member = %v, want the invited role and no leftover grants", back)
	}
}

// Nothing in the console or the API could change users.may_view_evidence, so
// only the workspace's first owner ever held it. The grant is now a deliberate,
// audited act of an administrator, with the same rules as the others here.
func TestEvidenceAccessIsAGrantedAndAuditedAct(t *testing.T) {
	f, owner := newMembersFixture(t)
	admin := f.userByEmail(t, "admin@alpha.example", false)["id"].(string)
	analyst := f.userByEmail(t, "analyst@alpha.example", false)["id"].(string)
	saID, _ := f.createServiceAccount(t, "bot@alpha.example", "analyst")

	put := func(token, id string, allowed bool, reason string) int {
		body := map[string]any{"allowed": allowed, "reason": reason}
		return f.sendJSON(t, http.MethodPut, "/api/v1/users/"+id+"/evidence-access", token, body).Code
	}

	for _, c := range []struct {
		name  string
		token string
		id    string
		allow bool
		why   string
		want  int
	}{
		{"an analyst grants", "token-a-analyst", analyst, true, "because", http.StatusForbidden},
		{"an auditor grants", "token-a-auditor", analyst, true, "because", http.StatusForbidden},
		{"no reason", "token-a", analyst, true, "  ", http.StatusBadRequest},
		{"your own", "token-a", admin, true, "because", http.StatusBadRequest},
		{"an admin changes an owner's", "token-a", owner.ID.String(), false, "because", http.StatusForbidden},
		{"a service account", "token-a", saID, true, "because", http.StatusNotFound},
		{"an admin grants an analyst", "token-a", analyst, true, "needs to confirm masked values in the payroll incident", http.StatusOK},
	} {
		if got := put(c.token, c.id, c.allow, c.why); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}

	if got := f.userByEmail(t, "analyst@alpha.example", false)["may_view_evidence"]; got != true {
		t.Errorf("may_view_evidence after the grant = %v, want true", got)
	}
	detail := f.lastAuditDetail(t, "user.evidence_access")
	if detail["allowed"] != true || detail["email"] != "analyst@alpha.example" ||
		detail["reason"] != "needs to confirm masked values in the payroll incident" {
		t.Errorf("audit detail = %v", detail)
	}

	// Withdrawing it works the same way, and a repeat changes nothing.
	if got := put("token-a", analyst, false, "task finished"); got != http.StatusOK {
		t.Fatalf("withdrawal = %d", got)
	}
	if got := f.userByEmail(t, "analyst@alpha.example", false)["may_view_evidence"]; got != false {
		t.Errorf("may_view_evidence after withdrawal = %v, want false", got)
	}
	if n := f.countAudit(t, "user.evidence_access"); n != 2 {
		t.Errorf("audit rows = %d, want 2 (grant and withdrawal)", n)
	}
	if got := put("token-a", analyst, false, "again"); got != http.StatusOK {
		t.Fatalf("repeat withdrawal = %d", got)
	}
	if n := f.countAudit(t, "user.evidence_access"); n != 2 {
		t.Errorf("a no-op change was audited (%d rows)", n)
	}
}
