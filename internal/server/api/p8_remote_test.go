package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// gaps-p8, GB8: session notes through the console API -- the technician and
// admins write, auditors read, nobody else sees the session, and every save
// is in the audit log.
func TestRemoteNotesRoleGatesIsolationAndAudit(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	code, body := rf.start(t, rf.owner, map[string]any{"device_id": rf.deviceID, "reason": "Excel add-in crashes on save"}, nil)
	if code != http.StatusCreated {
		t.Fatalf("start = %d %v", code, body)
	}
	id, _ := sessionOf(t, body)
	base := "/api/v1/remote/sessions/" + id + "/notes"

	rec := rf.idReq(t, http.MethodPost, base, rf.owner, map[string]any{"body": "Reproduced: save fails in Excel."}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("technician note = %d %s", rec.Code, rec.Body)
	}
	if rec := rf.idReq(t, http.MethodPost, base, rf.owner, map[string]any{"body": ""}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("empty note = %d", rec.Code)
	}
	// The auditor reads but may not write.
	rec = rf.do(t, http.MethodGet, base, "token-a-auditor")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Reproduced: save fails") {
		t.Errorf("auditor read = %d %s", rec.Code, rec.Body)
	}
	if rec := rf.do(t, http.MethodPost, base, "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor write = %d", rec.Code)
	}
	// Another member, not the technician and not a reader, sees nothing.
	if rec := rf.idReq(t, http.MethodGet, base, rf.techCookie, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("another member read = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPost, base, rf.techCookie, map[string]any{"body": "x"}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("another member write = %d", rec.Code)
	}
	// Another tenant's admin: not found.
	if rec := rf.do(t, http.MethodGet, base, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("other tenant read = %d", rec.Code)
	}
	notes := rf.auditDetails(t, "remote.session.note")
	if len(notes) != 1 || !strings.Contains(notes[0], "Reproduced: save fails") {
		t.Errorf("note audit = %v", notes)
	}
}
