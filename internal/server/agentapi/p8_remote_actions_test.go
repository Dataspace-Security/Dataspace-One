package agentapi_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/remote"
)

// gaps-p8, GB8: the device reports each Ctrl+Alt+Del and paste it applied,
// and the server audits them only while control is granted, with a paste's
// length and never its text. Notes are saved with an audit row.

func (r *remoteRig) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := r.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from audit_log where tenant_id = $1 and action = $2`, r.tenant.ID, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRemoteControlActionsAreAuditedOnlyUnderControl(t *testing.T) {
	r := newRemoteRig(t)
	sess, _ := r.request(t, protocol.RemoteCapControl)
	id := sess.ID.String()
	r.grantFromCommandPoll(t)
	for _, st := range []string{protocol.RemoteStatePrompted, protocol.RemoteStateAccepted, protocol.RemoteStateActive} {
		if code, _ := r.report(t, id, protocol.RemoteStateReport{State: st}); code != http.StatusOK {
			t.Fatalf("%s = %d", st, code)
		}
	}
	paste := protocol.RemoteStateReport{Actions: []protocol.RemoteAction{
		{Kind: protocol.RemoteActionSecureAttention}, {Kind: protocol.RemoteActionPaste, Chars: 38}, {Kind: "format_disk"},
	}}
	// View only: reported actions are not recorded.
	if code, _ := r.report(t, id, paste); code != http.StatusOK {
		t.Fatalf("actions before control = %d", code)
	}
	if n := r.auditCount(t, "remote.session.paste") + r.auditCount(t, "remote.session.secure_attention"); n != 0 {
		t.Fatalf("%d actions recorded without control", n)
	}
	if code, _ := r.report(t, id, protocol.RemoteStateReport{Granted: protocol.RemoteCapControl}); code != http.StatusOK {
		t.Fatalf("grant control = %d", code)
	}
	if code, _ := r.report(t, id, paste); code != http.StatusOK {
		t.Fatalf("actions = %d", code)
	}
	if n := r.auditCount(t, "remote.session.secure_attention"); n != 1 {
		t.Errorf("secure attention rows = %d, want 1", n)
	}
	d := r.auditDetail(t, "remote.session.paste")
	if !strings.Contains(d, `"chars": 38`) && !strings.Contains(d, `"chars":38`) {
		t.Errorf("paste audit lacks its length: %s", d)
	}
	if strings.Contains(r.auditText(t), "format_disk") {
		t.Error("an unknown action kind was recorded")
	}
}

func TestRemoteNotesAreSavedAuditedAndValidated(t *testing.T) {
	r := newRemoteRig(t)
	ctx := context.Background()
	sess, _ := r.request(t, protocol.RemoteCapControl)
	by := remote.Actor{UserID: r.tech.ID, Email: r.tech.Email}

	if _, err := r.svc.AddNote(ctx, r.tenant.ID, sess.ID, by, "   "); !errors.Is(err, remote.ErrInvalid) {
		t.Errorf("empty note: %v", err)
	}
	if _, err := r.svc.AddNote(ctx, r.tenant.ID, sess.ID, by, strings.Repeat("x", 2001)); !errors.Is(err, remote.ErrInvalid) {
		t.Errorf("long note: %v", err)
	}
	n, err := r.svc.AddNote(ctx, r.tenant.ID, sess.ID, by, "Excel add-in reinstalled; save works.\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if n.Body != "Excel add-in reinstalled; save works." || n.AuthorEmail != r.tech.Email {
		t.Errorf("note = %+v", n)
	}
	notes, err := r.env.DB.RemoteSessionNotes(ctx, r.tenant.ID, sess.ID)
	if err != nil || len(notes) != 1 {
		t.Fatalf("notes = %v %v", notes, err)
	}
	if d := r.auditDetail(t, "remote.session.note"); !strings.Contains(d, "Excel add-in reinstalled") {
		t.Errorf("note audit = %s", d)
	}
}
