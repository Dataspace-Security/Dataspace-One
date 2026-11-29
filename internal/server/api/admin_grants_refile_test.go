package api_test

import (
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// grantRows counts every role.grant_admin request ever filed for a person
// (route user.role), whatever its status.
func (f *fixture) grantRows(t *testing.T, userID string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select count(*) from change_approvals
		where tenant_id = $1 and action = 'role.grant_admin' and params->>'route' = 'user.role'
		  and params->'path_values'->>'id' = $2`, f.tenantA.ID, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// livePending counts the pending, unexpired role.grant_admin requests for a
// person.
func (f *fixture) livePending(t *testing.T, userID string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select count(*) from change_approvals
		where tenant_id = $1 and action = 'role.grant_admin' and params->>'route' = 'user.role'
		  and params->'path_values'->>'id' = $2 and status = 'pending' and expires_at > now()`, f.tenantA.ID, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) ageGrant(t *testing.T, id, set string) {
	t.Helper()
	if _, err := f.env.AdminConn(t).Exec(t.Context(), `update change_approvals set `+set+` where id = $1`, id); err != nil {
		t.Fatal(err)
	}
}

func deny(t *testing.T, f *fixture, id, token string) {
	t.Helper()
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/deny", token, map[string]any{"note": "no"}); rec.Code != http.StatusOK {
		t.Fatalf("deny %s as %s = %d %s", id, token, rec.Code, rec.Body)
	}
}

var scimAdminRolePatch = map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "roles",
	"value": []map[string]any{{"value": "admin", "primary": true}}}}}

// NEW-M1 (final review 2): after an owner denied a held SCIM elevation, the
// next push filed it again -- a new request, a new notice to every approver
// and a new audit row per push. A refusal now holds until the facts change
// or a week passes, and the same goes for a request left to expire.
func TestARefusedSCIMElevationIsNotFiledAgainOnEveryPush(t *testing.T) {
	f := newAuthzFixture(t).fixture
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("neha.s@alpha.example", "admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	uid := decode(t, rec.Body)["id"].(string)
	id, _ := f.newestGrant(t, "user.role")

	// The SCIM key's minter cannot approve what the key pushed (NEW-H1).
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("the SCIM key's minter approving = %d %s, want 403", rec.Code, rec.Body)
	}
	deny(t, f, id, "token-a-owner")
	held := f.countAudit(t, "user.elevation_held")

	for i := 0; i < 3; i++ {
		if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, scimAdminRolePatch); rec.Code != http.StatusOK {
			t.Fatalf("push %d = %d %s", i, rec.Code, rec.Body)
		}
	}
	if n := f.grantRows(t, uid); n != 1 {
		t.Fatalf("requests after a denial and three pushes = %d, want 1", n)
	}
	if n := f.countAudit(t, "user.elevation_held"); n != held {
		t.Errorf("elevation_held rows = %d after refused pushes, want %d (no new row)", n, held)
	}
	if role := f.userIn(t, "neha.s@alpha.example").Role; role != "analyst" {
		t.Fatalf("role = %q", role)
	}

	// A week on, the push is a question again: filed once.
	f.ageGrant(t, id, `decided_at = now() - interval '8 days'`)
	f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, scimAdminRolePatch)
	f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, scimAdminRolePatch)
	if n := f.livePending(t, uid); n != 1 || f.grantRows(t, uid) != 2 {
		t.Fatalf("after the cool-off: pending %d, total %d; want 1 and 2", n, f.grantRows(t, uid))
	}

	// Left to expire, a SCIM request is a refusal too.
	second, _ := f.newestGrant(t, "user.role")
	f.ageGrant(t, second, `expires_at = now() - interval '1 hour'`)
	f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, scimAdminRolePatch)
	if n := f.grantRows(t, uid); n != 2 {
		t.Fatalf("requests after an expiry and a push = %d, want 2", n)
	}

	// Re-activation is a change (L-5): asked for again.
	off := map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}}}
	on := map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "active", "value": true}}}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, off); rec.Code != http.StatusOK {
		t.Fatalf("deactivate = %d %s", rec.Code, rec.Body)
	}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, on); rec.Code != http.StatusOK {
		t.Fatalf("reactivate = %d %s", rec.Code, rec.Body)
	}
	if n := f.livePending(t, uid); n != 1 || f.grantRows(t, uid) != 3 {
		t.Fatalf("after re-activation: pending %d, total %d; want 1 and 3", n, f.grantRows(t, uid))
	}
}

// A member held through an Admin-mapped group is not filed again by pushes
// that change nothing about them once refused; leaving and re-joining the
// group is a change and is filed.
func TestARefusedGroupElevationWaitsForAMembershipChange(t *testing.T) {
	f := newAuthzFixture(t).fixture
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	analyst := f.userIn(t, "analyst@alpha.example")
	auditor := f.userIn(t, "auditor@alpha.example")
	// The group is mapped to Admin while the setting is off.
	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, scimRoleGroup("DLP Admins", "admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body)
	}
	gid := decode(t, rec.Body)["id"].(string)
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	member := func(op string, who string) {
		t.Helper()
		body := map[string]any{"Operations": []map[string]any{{"op": op, "path": "members",
			"value": []map[string]any{{"value": who}}}}}
		if op == "remove" {
			body = map[string]any{"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "` + who + `"]`}}}
		}
		if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+gid, token, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
			t.Fatalf("%s member = %d %s", op, rec.Code, rec.Body)
		}
	}
	member("add", analyst.ID.String())
	id, _ := f.newestGrant(t, "user.role")
	deny(t, f, id, "token-a-owner")

	// Another person joining recomputes the group: the refused member is
	// not asked for again, the newcomer is.
	member("add", auditor.ID.String())
	if n := f.grantRows(t, analyst.ID.String()); n != 1 {
		t.Fatalf("refused member's requests after an unrelated push = %d, want 1", n)
	}
	if n := f.grantRows(t, auditor.ID.String()); n != 1 {
		t.Fatalf("newcomer's requests = %d, want 1", n)
	}
	// Leaving and re-joining is a change.
	member("remove", analyst.ID.String())
	member("add", analyst.ID.String())
	if n := f.grantRows(t, analyst.ID.String()); n != 2 {
		t.Fatalf("requests after re-joining = %d, want 2", n)
	}
}

// L-5: an elevation a SAML sign-in held, left to expire unanswered, is asked
// for again on the person's next sign-in -- once -- and a denial holds.
func TestAnExpiredSSOElevationIsFiledAgainAtTheNextSignIn(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, map[string]any{
		"provision_users": true, "default_role": "auditor",
		"group_roles": map[string]string{"DLP-Admins": "admin"},
	})
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	f.samlSignIn(t, idp, "late@alpha.example", "DLP-Admins")
	u := f.userIn(t, "late@alpha.example")
	id, _ := f.newestGrant(t, "user.role")
	f.ageGrant(t, id, `expires_at = now() - interval '1 hour'`)

	f.samlSignIn(t, idp, "late@alpha.example", "DLP-Admins")
	f.samlSignIn(t, idp, "late@alpha.example", "DLP-Admins")
	if n := f.livePending(t, u.ID.String()); n != 1 || f.grantRows(t, u.ID.String()) != 2 {
		t.Fatalf("after an expiry and two sign-ins: pending %d, total %d; want 1 and 2", n, f.grantRows(t, u.ID.String()))
	}
	again, _ := f.newestGrant(t, "user.role")
	deny(t, f, again, "token-a")
	f.samlSignIn(t, idp, "late@alpha.example", "DLP-Admins")
	if n := f.grantRows(t, u.ID.String()); n != 2 {
		t.Fatalf("a sign-in after a denial filed again: %d requests", n)
	}
	// Someone the mapping no longer makes an Admin is not asked for.
	f.ageGrant(t, again, `decided_at = now() - interval '8 days'`)
	f.samlSignIn(t, idp, "late@alpha.example", "Everyone")
	if n := f.grantRows(t, u.ID.String()); n != 2 {
		t.Fatalf("a sign-in outside the Admin group filed: %d requests", n)
	}
	// An account made on the Members page is never raised by its sign-in.
	f.samlSignIn(t, idp, "analyst@alpha.example", "DLP-Admins")
	if n := f.grantRows(t, f.userIn(t, "analyst@alpha.example").ID.String()); n != 0 {
		t.Fatalf("an existing analyst's sign-in filed %d requests", n)
	}
}
