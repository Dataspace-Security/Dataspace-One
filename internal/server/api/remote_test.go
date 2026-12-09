package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Remote connect's console API: off until the owner turns it on (with
// step-up), each capability its own permission, step-up for control and
// shell, a signed-in session only, the grant token on every signalling call,
// and an unattended session only on a tagged device after a second person.

type remoteFixture struct {
	*fixture
	ownerU      store.User
	owner       *http.Cookie
	tech        store.User
	techCookie  *http.Cookie
	deviceID    string
	otherDevice string
	enrolled    bool
}

func newRemoteFixture(t *testing.T) *remoteFixture {
	t.Helper()
	f := newFixture(t)
	ownerU := f.owner(t)
	owner := f.sessionFor(t, ownerU)
	tech := f.userIn(t, "analyst@alpha.example")
	rf := &remoteFixture{fixture: f, ownerU: ownerU, owner: owner, tech: tech, techCookie: f.sessionFor(t, tech)}
	conn := f.env.AdminConn(t)
	if err := conn.QueryRow(context.Background(), `select id::text from devices where tenant_id = $1 limit 1`,
		f.tenantA.ID).Scan(&rf.deviceID); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(context.Background(), `select id::text from devices where tenant_id = $1 limit 1`,
		f.tenantB.ID).Scan(&rf.otherDevice); err != nil {
		t.Fatal(err)
	}
	// The Security controls capability is on, so these tests are about the
	// remote connect settings; TestRemoteConnectCapabilityOff... switches it.
	if _, err := f.env.DB.SetTenantCapability(context.Background(), f.tenantA.ID, protocol.CapabilityRemoteConnect,
		true, nil, ownerU.ID); err != nil {
		t.Fatal(err)
	}
	return rf
}

// grant gives the technician a custom role holding perms.
func (rf *remoteFixture) grant(t *testing.T, perms ...string) {
	t.Helper()
	ctx := context.Background()
	name := "helpdesk-" + uuid.NewString()[:6]
	if _, err := rf.env.DB.CreateRBACRole(ctx, store.RBACRole{TenantID: rf.tenantA.ID, Name: name, Permissions: perms}); err != nil {
		t.Fatal(err)
	}
	if err := rf.env.DB.SetUserRBACRoles(ctx, rf.tenantA.ID, rf.tech.ID, []string{name}, &rf.ownerU.ID); err != nil {
		t.Fatal(err)
	}
}

// enable switches remote connect on as the owner, with step-up.
func (rf *remoteFixture) enable(t *testing.T, settings map[string]any) {
	t.Helper()
	if !rf.enrolled {
		rf.enrolTOTP(t, rf.owner)
		rf.enrolled = true
	}
	rec := rf.idReq(t, http.MethodPut, "/api/v1/remote/settings", rf.owner, settings, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable = %d %s", rec.Code, rec.Body)
	}
}

func (rf *remoteFixture) start(t *testing.T, cookie *http.Cookie, body map[string]any, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions", cookie, body, hdr)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func sessionOf(t *testing.T, body map[string]any) (id, token string) {
	t.Helper()
	sess, _ := body["session"].(map[string]any)
	id, _ = sess["id"].(string)
	token, _ = body["grant_token"].(string)
	if id == "" {
		t.Fatalf("no session in %v", body)
	}
	return id, token
}

func TestRemoteConnectIsOffUntilTheOwnerTurnsItOnWithStepUp(t *testing.T) {
	rf := newRemoteFixture(t)
	view := map[string]any{"device_id": rf.deviceID, "reason": "Printer driver keeps failing"}

	// Off by default: even the owner, who holds every remote permission, is
	// refused.
	if code, body := rf.start(t, rf.owner, view, nil); code != http.StatusForbidden || body["code"] != "remote_disabled" {
		t.Fatalf("while off = %d %v", code, body)
	}
	rec := rf.idReq(t, http.MethodGet, "/api/v1/remote/settings", rf.techCookie, nil, nil)
	if rec.Code != 200 || decode(t, rec.Body)["enabled"] != false {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	// An administrator cannot switch it on; the owner must, and step-up asks.
	admin := rf.signIn(t, "token-a")
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/remote/settings", admin, map[string]any{"enabled": true}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin switching on = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/remote/settings", rf.owner, map[string]any{"enabled": true}, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("owner without step-up = %d %s", rec.Code, rec.Body)
	}
	rf.enable(t, map[string]any{"enabled": true})
	if d := rf.auditDetails(t, "remote.settings.update"); len(d) != 1 || !strings.Contains(d[0], `"enabled":true`) || !strings.Contains(d[0], `"step_up"`) {
		t.Errorf("settings audit = %v", d)
	}

	// Recording cannot be switched on while nothing records: the person
	// would be told something untrue.
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/remote/settings", rf.owner,
		map[string]any{"enabled": true, "recording_enabled": true}, reason(goodReason)); rec.Code != http.StatusBadRequest {
		t.Errorf("recording switched on = %d %s", rec.Code, rec.Body)
	}
	// The settings say what this caller may ask for.
	rec = rf.idReq(t, http.MethodGet, "/api/v1/remote/settings", rf.owner, nil, nil)
	if body := rec.Body.String(); !strings.Contains(body, `"can":["view","control","files","shell"]`) || !strings.Contains(body, `"owner":true`) {
		t.Errorf("owner's settings = %s", body)
	}

	// On: the owner can start a view session.
	code, body := rf.start(t, rf.owner, view, nil)
	if code != http.StatusCreated {
		t.Fatalf("owner after switching on = %d %v", code, body)
	}
	if _, token := sessionOf(t, body); len(token) < 40 {
		t.Errorf("grant token %q", token)
	}
	// One live session per device.
	if code, _ := rf.start(t, rf.owner, view, nil); code != http.StatusConflict {
		t.Errorf("second live session = %d", code)
	}
	// Switching off needs no step-up and ends what is in flight.
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/remote/settings", rf.owner, map[string]any{"enabled": false}, nil); rec.Code != 200 {
		t.Errorf("switching off = %d %s", rec.Code, rec.Body)
	}
}

func TestRemoteCapabilitiesArePermissionsAndControlAsksForStepUp(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	view := map[string]any{"device_id": rf.deviceID, "ticket": "INC-77"}
	control := map[string]any{"device_id": rf.deviceID, "ticket": "INC-77", "capabilities": []string{"control"}}
	shell := map[string]any{"device_id": rf.deviceID, "ticket": "INC-77", "capabilities": []string{"shell"}}

	// An administrator holds none of them by default; neither does the analyst.
	admin := rf.signIn(t, "token-a")
	if code, _ := rf.start(t, admin, view, nil); code != http.StatusForbidden {
		t.Errorf("admin without remote.view = %d", code)
	}
	if code, _ := rf.start(t, rf.techCookie, view, nil); code != http.StatusForbidden {
		t.Errorf("analyst without remote.view = %d", code)
	}

	rf.grant(t, "remote.view")
	if code, body := rf.start(t, rf.techCookie, control, nil); code != http.StatusForbidden || !strings.Contains(body["error"].(string), "remote.control") {
		t.Errorf("control without remote.control = %d %v", code, body)
	}
	code, body := rf.start(t, rf.techCookie, view, nil)
	if code != http.StatusCreated {
		t.Fatalf("view with remote.view = %d %v", code, body)
	}
	id, _ := sessionOf(t, body)
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions/"+id+"/end", rf.techCookie, nil, nil); rec.Code != 200 {
		t.Fatalf("end = %d", rec.Code)
	}

	// The same person over an API key: refused, there is no one to step up.
	if rec := rf.do(t, http.MethodGet, "/api/v1/remote/sessions", "token-a-analyst"); rec.Code != 200 {
		t.Errorf("history over a key = %d", rec.Code)
	}
	req := map[string]any{"device_id": rf.deviceID, "ticket": "INC-77"}
	rec := rf.postJSON(t, "/api/v1/remote/sessions", "token-a-analyst", req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "signed-in console session") {
		t.Errorf("session over a key = %d %s", rec.Code, rec.Body)
	}

	// Control: the permission, then step-up.
	rf.grant(t, "remote.view", "remote.control")
	if code, body := rf.start(t, rf.techCookie, control, nil); code != http.StatusForbidden || body["code"] != "step_up_required" {
		t.Errorf("control without step-up = %d %v", code, body)
	}
	if code, _ := rf.start(t, rf.techCookie, shell, nil); code != http.StatusForbidden {
		t.Errorf("shell without remote.shell = %d", code)
	}
	rf.enrolTOTP(t, rf.techCookie)
	code, body = rf.start(t, rf.techCookie, control, reason("Helping fix the VPN client settings"))
	if code != http.StatusCreated {
		t.Fatalf("control with step-up = %d %v", code, body)
	}
	d := rf.auditDetails(t, "remote.session.request")
	last := d[len(d)-1]
	if !strings.Contains(last, `"capabilities":["view","control"]`) || !strings.Contains(last, "Helping fix the VPN") {
		t.Errorf("request audit = %s", last)
	}
}

func TestRemoteSignallingNeedsTheGrantTokenAndTheTechnician(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	code, body := rf.start(t, rf.owner, map[string]any{"device_id": rf.deviceID, "reason": "Outlook profile is corrupt"}, nil)
	if code != http.StatusCreated {
		t.Fatalf("start = %d %v", code, body)
	}
	id, token := sessionOf(t, body)
	base := "/api/v1/remote/sessions/" + id

	// Before the person answers, ICE is not handed out even with the token.
	if rec := rf.idReq(t, http.MethodGet, base+"/ice", rf.owner, nil, map[string]string{api.RemoteGrantHeader: token}); rec.Code != http.StatusConflict {
		t.Errorf("ice before consent = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodGet, base+"/ice", rf.owner, nil, map[string]string{api.RemoteGrantHeader: "guess"}); rec.Code != http.StatusForbidden {
		t.Errorf("ice with a wrong token = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodGet, base+"/ice", rf.owner, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("ice with no token = %d", rec.Code)
	}
	// Another member, even with remote.view, does not see this session at all.
	rf.grant(t, "remote.view")
	if rec := rf.idReq(t, http.MethodGet, base+"/signal", rf.techCookie, nil, map[string]string{api.RemoteGrantHeader: token}); rec.Code != http.StatusNotFound {
		t.Errorf("someone else's signalling = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodGet, base, rf.techCookie, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("someone else's session = %d", rec.Code)
	}
	// The auditor reads it, and the history.
	if rec := rf.do(t, http.MethodGet, base, "token-a-auditor"); rec.Code != 200 {
		t.Errorf("auditor reading = %d", rec.Code)
	}
	rec := rf.do(t, http.MethodGet, "/api/v1/remote/sessions", "token-a-auditor")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), id) {
		t.Errorf("auditor history = %d", rec.Code)
	}
	// The technician's own history holds it; no token or hash ever appears.
	rec = rf.idReq(t, http.MethodGet, "/api/v1/remote/sessions", rf.owner, nil, nil)
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), "token_hash") {
		t.Error("the history carries the token")
	}
	// Another tenant's device is not found.
	if code, _ := rf.start(t, rf.owner, map[string]any{"device_id": rf.otherDevice, "ticket": "X-1"}, nil); code != http.StatusNotFound {
		t.Errorf("another tenant's device = %d", code)
	}
	// After the end, the token is worthless.
	rf.idReq(t, http.MethodPost, base+"/end", rf.owner, nil, nil)
	if rec := rf.idReq(t, http.MethodGet, base+"/signal", rf.owner, nil, map[string]string{api.RemoteGrantHeader: token}); rec.Code != http.StatusGone {
		t.Errorf("signalling after the end = %d", rec.Code)
	}
	closed := rf.auditDetails(t, "remote.session.closed")
	if len(closed) != 1 || !strings.Contains(closed[0], `"consent":"cancelled"`) || strings.Contains(closed[0], token) {
		t.Errorf("closing audit = %v", closed)
	}
	for _, action := range []string{"remote.session.request", "remote.settings.update"} {
		for _, d := range rf.auditDetails(t, action) {
			if strings.Contains(d, token) {
				t.Errorf("%s carries the token", action)
			}
		}
	}
}

func TestUnattendedNeedsATaggedDeviceAndASecondPerson(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	unattended := map[string]any{"device_id": rf.deviceID, "reason": "Nightly batch job hung on the kiosk", "unattended": true}

	if code, _ := rf.start(t, rf.owner, unattended, nil); code != http.StatusForbidden {
		t.Errorf("unattended while the workspace does not allow it = %d", code)
	}
	rf.enable(t, map[string]any{"enabled": true, "unattended_enabled": true})
	if code, _ := rf.start(t, rf.owner, unattended, nil); code != http.StatusForbidden {
		t.Errorf("unattended on an untagged device = %d", code)
	}
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/devices/"+rf.deviceID+"/remote-tag", rf.techCookie, map[string]string{"tag": "kiosk"}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("non-owner tagging = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/devices/"+rf.deviceID+"/remote-tag", rf.owner, map[string]string{"tag": "laptop"}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad tag = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/devices/"+rf.deviceID+"/remote-tag", rf.owner, map[string]string{"tag": "kiosk"}, nil); rec.Code != 200 {
		t.Fatalf("tag = %d %s", rec.Code, rec.Body)
	}

	code, body := rf.start(t, rf.owner, unattended, nil)
	if code != http.StatusAccepted || body["grant_token"] != nil {
		t.Fatalf("unattended = %d %v", code, body)
	}
	id, _ := sessionOf(t, body)
	approval, _ := body["pending_approval"].(string)
	// Not dispatchable yet, and the requester cannot approve their own.
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions/"+id+"/dispatch", rf.owner, nil, nil); rec.Code != http.StatusConflict {
		t.Errorf("dispatch before approval = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", rf.owner, map[string]string{"note": "self"}, nil); rec.Code == 200 {
		t.Fatal("the requester approved their own unattended session")
	}
	// The second person must hold remote.view.
	admin := rf.signIn(t, "token-a")
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", admin, map[string]string{"note": "ok"}, nil); rec.Code == 200 {
		t.Error("an approver without remote.view approved")
	}
	rf.grant(t, "remote.view", "approval.decide")
	// Approving opens the unattended session, so it owes the step-up the
	// request did: a session with no fresh factor is refused.
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", rf.techCookie, map[string]string{"note": "Confirmed with the store manager"}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("approve without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	rf.enrolTOTP(t, rf.techCookie)
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", rf.techCookie, map[string]string{"note": "Confirmed with the store manager"}, reason(goodReason)); rec.Code != 200 {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if d := rf.auditDetails(t, "remote.session.approve"); len(d) != 1 || !strings.Contains(d[0], approval) {
		t.Errorf("approval audit = %v", d)
	}
	// Only the technician who asked dispatches it, and gets the token then.
	if rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions/"+id+"/dispatch", rf.techCookie, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("someone else dispatching = %d", rec.Code)
	}
	rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions/"+id+"/dispatch", rf.owner, nil, nil)
	out := decode(t, rec.Body)
	if rec.Code != 200 || out["grant_token"] == nil {
		t.Fatalf("dispatch = %d %v", rec.Code, out)
	}
	sess, _ := out["session"].(map[string]any)
	if sess["consent"] != "unattended" || sess["unattended"] != true {
		t.Errorf("dispatched = %v", sess)
	}
	// The tenant cannot make it a one-person act.
	if rec := rf.idReq(t, http.MethodPut, "/api/v1/change-approvals/settings", rf.owner,
		map[string]string{"action": "remote.unattended", "mode": "direct"}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unattended made direct = %d", rec.Code)
	}
}

// The Security controls capability is the authoritative switch: with the
// remote connect settings on but the capability off, no session is started
// or dispatched and no signalling is served; switching it off ends the
// sessions in flight.
func TestRemoteConnectCapabilityOffRefusesSessionsAndEndsThem(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	view := map[string]any{"device_id": rf.deviceID, "reason": "Outlook profile is corrupt"}
	code, body := rf.start(t, rf.owner, view, nil)
	if code != http.StatusCreated {
		t.Fatalf("start = %d %v", code, body)
	}
	id, token := sessionOf(t, body)
	base := "/api/v1/remote/sessions/" + id

	if rec := rf.idReq(t, http.MethodPut, "/api/v1/security/capabilities/"+protocol.CapabilityRemoteConnect, rf.owner,
		map[string]any{"enabled": false}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("switching the capability off = %d %s", rec.Code, rec.Body)
	}
	rec := rf.idReq(t, http.MethodGet, base, rf.owner, nil, nil)
	if got := decode(t, rec.Body); got["state"] != protocol.RemoteStateEnded || got["end_reason"] != "remote_connect_disabled" {
		t.Errorf("session after the switch = %v", got)
	}

	// The settings still say on; the capability is what decides.
	if code, body := rf.start(t, rf.owner, view, nil); code != http.StatusConflict || body["code"] != "capability_off" {
		t.Errorf("start while the capability is off = %d %v", code, body)
	}
	if rec := rf.idReq(t, http.MethodGet, base+"/signal", rf.owner, nil, map[string]string{api.RemoteGrantHeader: token}); rec.Code != http.StatusConflict {
		t.Errorf("signalling while the capability is off = %d", rec.Code)
	}
	if rec := rf.idReq(t, http.MethodPost, base+"/dispatch", rf.owner, nil, nil); rec.Code != http.StatusConflict {
		t.Errorf("dispatch while the capability is off = %d", rec.Code)
	}
	rec = rf.idReq(t, http.MethodGet, "/api/v1/remote/settings", rf.owner, nil, nil)
	if body := rec.Body.String(); !strings.Contains(body, `"enabled":true`) || !strings.Contains(body, `"can":[]`) {
		t.Errorf("settings while the capability is off = %s", body)
	}
}

// The account signed in at the device (local_user) names a person: the
// session list, the session and the end response follow the pseudonym rule
// every list follows.
func TestRemoteSessionLocalUserFollowsThePseudonymRule(t *testing.T) {
	rf := newRemoteFixture(t)
	rf.enable(t, map[string]any{"enabled": true})
	rf.grant(t, "remote.view")
	code, body := rf.start(t, rf.techCookie, map[string]any{"device_id": rf.deviceID, "reason": "Printer driver keeps failing"}, nil)
	if code != http.StatusCreated {
		t.Fatalf("start = %d %v", code, body)
	}
	id, _ := sessionOf(t, body)
	if _, err := rf.env.AdminConn(t).Exec(context.Background(),
		`update remote_sessions set local_user = 'CORP\priya' where id = $1`, id); err != nil {
		t.Fatal(err)
	}
	privacy := func(on bool) {
		t.Helper()
		if rec := rf.idReq(t, http.MethodPut, "/api/v1/privacy", rf.owner, map[string]any{"pseudonymise_users": on, "reveal_requires_approval": false}, nil); rec.Code != http.StatusOK {
			t.Fatalf("pseudonyms %v = %d %s", on, rec.Code, rec.Body)
		}
	}
	// shown is local_user from the list and from the session itself, which
	// must agree; a bearer token or the owner's console session.
	shown := func(token string) string {
		t.Helper()
		var list, one *httptest.ResponseRecorder
		if token == "" {
			list = rf.idReq(t, http.MethodGet, "/api/v1/remote/sessions", rf.owner, nil, nil)
			one = rf.idReq(t, http.MethodGet, "/api/v1/remote/sessions/"+id, rf.owner, nil, nil)
		} else {
			list = rf.do(t, http.MethodGet, "/api/v1/remote/sessions", token)
			one = rf.do(t, http.MethodGet, "/api/v1/remote/sessions/"+id, token)
		}
		if list.Code != http.StatusOK || one.Code != http.StatusOK {
			t.Fatalf("%q: list = %d %s, get = %d %s", token, list.Code, list.Body, one.Code, one.Body)
		}
		sessions := decode(t, list.Body)["sessions"].([]any)
		if len(sessions) != 1 {
			t.Fatalf("%q: %d sessions listed", token, len(sessions))
		}
		row, got := sessions[0].(map[string]any), decode(t, one.Body)
		if row["local_user"] != got["local_user"] || row["user_pseudonymous"] != got["user_pseudonymous"] {
			t.Errorf("%q: list row %v and session %v disagree", token, row, got)
		}
		return got["local_user"].(string)
	}

	// Pseudonyms off: the recorded account, to everyone who reads sessions.
	for _, token := range []string{"", "token-a", "token-a-auditor", "token-a-analyst"} {
		if got := shown(token); got != `CORP\priya` {
			t.Errorf("pseudonyms off: %q sees %q", token, got)
		}
	}

	// On: the readers (admin, auditor) and the technician see one pseudonym;
	// the owner holds people.identify.
	privacy(true)
	var pseudonym string
	for _, token := range []string{"token-a", "token-a-auditor", "token-a-analyst"} {
		got := shown(token)
		if !pseudonymShape.MatchString(got) || (pseudonym != "" && got != pseudonym) {
			t.Errorf("pseudonyms on: %q sees %q, want one stable pseudonym", token, got)
		}
		pseudonym = got
	}
	if got := shown(""); got != `CORP\priya` {
		t.Errorf("pseudonyms on: the owner sees %q, want the recorded account", got)
	}
	// A technician given people.identify sees the account.
	rf.grant(t, "remote.view", "people.identify")
	if got := shown("token-a-analyst"); got != `CORP\priya` {
		t.Errorf("technician with people.identify sees %q", got)
	}
	rf.grant(t, "remote.view")

	// Ending answers with the session as the caller is shown it.
	rec := rf.idReq(t, http.MethodPost, "/api/v1/remote/sessions/"+id+"/end", rf.techCookie, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("end = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["local_user"] != pseudonym || got["user_pseudonymous"] != true {
		t.Errorf("end response = %v, want %q", got, pseudonym)
	}
}
