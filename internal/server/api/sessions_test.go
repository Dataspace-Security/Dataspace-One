package api_test

import (
	"context"
	"net/http"
	"testing"
)

// GET /api/v1/sessions and DELETE /api/v1/sessions/{id}: a user's own
// active-sessions list and the ability to end one that is not the session
// making the request. handleDeleteSession (DELETE /api/v1/session, no id)
// already covers ending the current one and clearing its cookie.

func TestListSessionsReturnsTheCallersOwnSessions(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	sessions, ok := body["sessions"].([]any)
	if !ok {
		t.Fatalf("no sessions array in response: %s", rec.Body)
	}
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions, want 1 (the one just signed in)", len(sessions))
	}
	entry, ok := sessions[0].(map[string]any)
	if !ok {
		t.Fatalf("sessions[0] is not an object: %v", sessions[0])
	}
	if entry["current"] != true {
		t.Errorf("current = %v, want true for the session making this request", entry["current"])
	}
	if entry["id"] == nil || entry["id"] == "" {
		t.Error("id is missing")
	}
	if entry["created_at"] == nil {
		t.Error("created_at is missing")
	}
}

func TestListSessionsRequiresAuth(t *testing.T) {
	f := newFixture(t)
	rec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestListSessionsShowsMultipleSessionsForTheSameUser(t *testing.T) {
	f := newFixture(t)
	first := f.signIn(t, "token-a")
	f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", first, "")
	body := decode(t, rec.Body)
	sessions, _ := body["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("got %d sessions after two sign-ins, want 2: %s", len(sessions), rec.Body)
	}

	current := 0
	for _, s := range sessions {
		if entry, ok := s.(map[string]any); ok && entry["current"] == true {
			current++
		}
	}
	if current != 1 {
		t.Errorf("%d sessions marked current, want exactly 1 (the one this request used)", current)
	}
}

func TestRevokeSessionEndsAnOtherSessionAndLeavesTheCurrentOneUsable(t *testing.T) {
	f := newFixture(t)
	first := f.signIn(t, "token-a")
	second := f.signIn(t, "token-a")

	listRec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", first, "")
	body := decode(t, listRec.Body)
	sessions, _ := body["sessions"].([]any)
	var otherID string
	for _, s := range sessions {
		if entry, ok := s.(map[string]any); ok && entry["current"] != true {
			otherID, _ = entry["id"].(string)
		}
	}
	if otherID == "" {
		t.Fatal("could not find the non-current session to revoke")
	}

	rec := f.withCookie(t, http.MethodDelete, "/api/v1/sessions/"+otherID, first, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d: %s", rec.Code, rec.Body)
	}

	// The revoked session's own cookie no longer authenticates anything.
	stillWorks := f.withCookie(t, http.MethodGet, "/api/v1/session", second, "")
	if stillWorks.Code != http.StatusUnauthorized {
		t.Errorf("the revoked session's cookie still authenticates: status = %d", stillWorks.Code)
	}

	// The session that made the revoke call is unaffected.
	stillCurrent := f.withCookie(t, http.MethodGet, "/api/v1/session", first, "")
	if stillCurrent.Code != http.StatusOK {
		t.Errorf("the session that issued the revoke was itself affected: status = %d", stillCurrent.Code)
	}
}

func TestRevokeSessionOnTheCurrentSessionIsRefused(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	listRec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", cookie, "")
	body := decode(t, listRec.Body)
	sessions, _ := body["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions, want 1", len(sessions))
	}
	selfID, _ := sessions[0].(map[string]any)["id"].(string)

	rec := f.withCookie(t, http.MethodDelete, "/api/v1/sessions/"+selfID, cookie, "same-origin")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 -- use sign-out for the current session", rec.Code)
	}

	// Refused, not silently signed out: the cookie still works.
	stillWorks := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, "")
	if stillWorks.Code != http.StatusOK {
		t.Errorf("a refused self-revoke ended the session anyway: status = %d", stillWorks.Code)
	}
}

// A member who is not an owner or admin revokes only their own sessions.
// (Owners and admins may end anyone's: identity_test.go.)
func TestRevokeSessionCannotEndAnotherUsersSession(t *testing.T) {
	f := newFixture(t)
	otherCookie := f.signIn(t, "token-a-auditor")
	analystCookie := f.signIn(t, "token-a-analyst")

	listRec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", analystCookie, "")
	body := decode(t, listRec.Body)
	sessions, _ := body["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions for the analyst, want 1", len(sessions))
	}
	analystSessionID, _ := sessions[0].(map[string]any)["id"].(string)

	rec := f.withCookie(t, http.MethodDelete, "/api/v1/sessions/"+analystSessionID, otherCookie, "same-origin")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 (not another user's session to revoke)", rec.Code)
	}

	stillWorks := f.withCookie(t, http.MethodGet, "/api/v1/session", analystCookie, "")
	if stillWorks.Code != http.StatusOK {
		t.Errorf("the analyst's session was ended by another user's revoke attempt: status = %d", stillWorks.Code)
	}
}

func TestRevokeSessionMalformedIDIsRejected(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodDelete, "/api/v1/sessions/not-a-uuid", cookie, "same-origin")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestRevokeSessionIsAuditedAsASessionNotAPolicy(t *testing.T) {
	f := newFixture(t)
	first := f.signIn(t, "token-a")
	f.signIn(t, "token-a")

	listRec := f.withCookie(t, http.MethodGet, "/api/v1/sessions", first, "")
	body := decode(t, listRec.Body)
	sessions, _ := body["sessions"].([]any)
	var otherID string
	for _, s := range sessions {
		if entry, ok := s.(map[string]any); ok && entry["current"] != true {
			otherID, _ = entry["id"].(string)
		}
	}
	if otherID == "" {
		t.Fatal("could not find the non-current session to revoke")
	}

	rec := f.withCookie(t, http.MethodDelete, "/api/v1/sessions/"+otherID, first, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d: %s", rec.Code, rec.Body)
	}

	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'session.revoke'
		  and target_type = 'session' and target_id = $2`,
		f.tenantA.ID, otherID).Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("session.revoke audit row with target_type='session' appears %d times, want 1 -- "+
			"got mislabeled under a different target_type", count)
	}
}

func TestRevokeSessionUnknownIDIsNotFound(t *testing.T) {
	f := newFixture(t)
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodDelete,
		"/api/v1/sessions/00000000-0000-0000-0000-000000000000", cookie, "same-origin")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// POST /api/v1/sessions/revoke-others ends every other session of the
// caller, keeps the one making the request, and leaves other people's alone.
func TestRevokeOtherSessionsKeepsTheCurrentOne(t *testing.T) {
	f := newFixture(t)
	current := f.signIn(t, "token-a-auditor")
	other1 := f.signIn(t, "token-a-auditor")
	other2 := f.signIn(t, "token-a-auditor")
	someoneElse := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodPost, "/api/v1/sessions/revoke-others", current, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["sessions_ended"]; got != float64(2) {
		t.Errorf("sessions_ended = %v, want 2", got)
	}
	for name, c := range map[string]*http.Cookie{"other1": other1, "other2": other2} {
		if r := f.withCookie(t, http.MethodGet, "/api/v1/session", c, ""); r.Code != http.StatusUnauthorized {
			t.Errorf("%s still authenticates: %d", name, r.Code)
		}
	}
	if r := f.withCookie(t, http.MethodGet, "/api/v1/session", current, ""); r.Code != http.StatusOK {
		t.Errorf("the calling session was ended: %d", r.Code)
	}
	if r := f.withCookie(t, http.MethodGet, "/api/v1/session", someoneElse, ""); r.Code != http.StatusOK {
		t.Errorf("another person's session was ended: %d", r.Code)
	}
	if f.countAudit(t, "session.revoke_others") != 1 {
		t.Error("not audited")
	}
}
