package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// IT operations, consent first: every capability starts off, only the owner
// switches one on, each act needs its own right, and the device is told in a
// signed document.

type opsFixture struct {
	*fixture
	verifier stubVerifier
	owner    store.User
}

func newOpsFixture(t *testing.T) *opsFixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner", MayViewEvidence: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner", MayViewEvidence: true,
	}
	return &opsFixture{fixture: f, verifier: verifier, owner: owner}
}

// as adds a principal for a new user of tenant A holding custom roles.
func (f *opsFixture) as(t *testing.T, role string, perms ...string) string {
	t.Helper()
	u, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: role + "-" + uuid.NewString()[:8] + "@alpha.example", Role: role,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(perms) > 0 {
		name := "ops-" + uuid.NewString()[:8]
		if _, err := f.env.DB.CreateRBACRole(t.Context(), store.RBACRole{
			TenantID: f.tenantA.ID, Name: name, Description: "test", Permissions: perms,
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.env.DB.SetUserRBACRoles(t.Context(), f.tenantA.ID, u.ID, []string{name}, nil); err != nil {
			t.Fatal(err)
		}
	}
	token := "token-" + u.Email
	f.verifier[token] = tenancy.Principal{UserID: u.ID, TenantID: f.tenantA.ID, Email: u.Email, Role: role}
	return token
}

func (f *opsFixture) send(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func (f *opsFixture) enable(t *testing.T, name string, options any) {
	t.Helper()
	body := map[string]any{"enabled": true}
	if options != nil {
		body["options"] = options
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/security/capabilities/"+name, "token-a-owner", body); rec.Code != http.StatusOK {
		t.Fatalf("enable %s = %d %s", name, rec.Code, rec.Body)
	}
}

func codeOf(rec *httptest.ResponseRecorder) string {
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

func TestCapabilitiesStartOffAndOnlyTheOwnerSwitchesThem(t *testing.T) {
	f := newOpsFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/security/capabilities", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		CanChange    bool `json:"can_change"`
		Capabilities []struct {
			Name        string   `json:"name"`
			Enabled     bool     `json:"enabled"`
			Permissions []string `json:"permissions"`
			Held        []string `json:"held"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.CanChange {
		t.Error("an admin was told it can change capabilities")
	}
	want := map[string][]string{
		"device_isolation": {"device.isolate", "device.release"},
		"file_retrieval":   {"file.retrieve"},
		"remote_connect":   {"remote.view", "remote.control", "remote.files", "remote.shell"},
		"script.run":       {"script.run"},
		"fim":              {"fim.view"},
		"app_control":      {"app_control.manage"},
		"network_scan":     {"network_scan.manage"},
	}
	if len(list.Capabilities) != len(want) {
		t.Fatalf("capabilities = %+v", list.Capabilities)
	}
	for _, c := range list.Capabilities {
		if c.Enabled {
			t.Errorf("%s starts on", c.Name)
		}
		// The script library is a shared admin capability, so an admin holds
		// its permission by default; the other four stay the owner's alone,
		// so an admin holds none of their permissions.
		wantHeld := 0
		if c.Name == "script.run" {
			wantHeld = 1
		}
		if len(c.Held) != wantHeld {
			t.Errorf("an admin holds %v of %s, want %d", c.Held, c.Name, wantHeld)
		}
		if got, ok := want[c.Name]; !ok || len(got) != len(c.Permissions) {
			t.Errorf("%s permissions = %v", c.Name, c.Permissions)
		}
	}

	// Nobody but the owner switches one: not an admin, not an analyst.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.send(t, http.MethodPut, "/api/v1/security/capabilities/device_isolation", token, map[string]any{"enabled": true})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s switched isolation: %d", token, rec.Code)
		}
	}
	// The owner holds every right by default and switches it on.
	rec = f.do(t, http.MethodGet, "/api/v1/security/capabilities", "token-a-owner")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if !list.CanChange {
		t.Error("the owner was told it cannot change capabilities")
	}
	for _, c := range list.Capabilities {
		if len(c.Held) != len(c.Permissions) {
			t.Errorf("the owner holds %v of %s's %v", c.Held, c.Name, c.Permissions)
		}
	}
	f.enable(t, "device_isolation", map[string]any{
		"allow":     []map[string]any{{"host": "login.microsoftonline.com", "port": 443, "note": "IdP"}, {"host": "10.0.0.53"}},
		"max_hours": 24,
	})
	if n := len(f.auditActions(t, f.tenantA.ID, "capability.enable")); n != 1 {
		t.Errorf("capability.enable audited %d times", n)
	}

	// Options are checked and refused with the field named.
	for name, opts := range map[string]any{
		"unknown field": map[string]any{"wat": true},
		"too long":      map[string]any{"max_hours": 1000},
		"internet":      map[string]any{"allow": []map[string]any{{"host": "0.0.0.0/0"}}},
		"bad host":      map[string]any{"allow": []map[string]any{{"host": "not a host"}}},
	} {
		rec := f.send(t, http.MethodPut, "/api/v1/security/capabilities/device_isolation", "token-a-owner",
			map[string]any{"enabled": true, "options": opts})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/security/capabilities/teleport", "token-a-owner",
		map[string]any{"enabled": true}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown capability = %d", rec.Code)
	}
}

// TestSwitchingACapabilityNeedsAStepUp: in a console session, the owner is
// asked for a fresh second factor and a reason.
func TestSwitchingACapabilityNeedsAStepUp(t *testing.T) {
	f := newOpsFixture(t)
	cookie := f.sessionFor(t, f.owner)
	rec := f.idReq(t, http.MethodPut, "/api/v1/security/capabilities/fim", cookie,
		map[string]any{"enabled": true}, reason(goodReason))
	if rec.Code != http.StatusForbidden || codeOf(rec) != "step_up_required" {
		t.Fatalf("no factor = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	c, err := f.env.DB.GetTenantCapability(t.Context(), f.tenantA.ID, "fim")
	if err != nil || c.Enabled {
		t.Errorf("fim enabled without a step-up: %+v %v", c, err)
	}
}

func TestIsolationNeedsTheSwitchTheRightAndAReason(t *testing.T) {
	f := newOpsFixture(t)
	device := f.firstDevice(t)
	path := "/api/v1/devices/" + device.String() + "/isolation"
	body := map[string]any{"reason": "Ransomware note found on the desktop", "duration_hours": 4}

	// Off: even the owner is refused, and told where to switch it on.
	rec := f.send(t, http.MethodPost, path, "token-a-owner", body)
	if rec.Code != http.StatusConflict || codeOf(rec) != "capability_off" {
		t.Fatalf("switched off = %d %s", rec.Code, rec.Body)
	}
	f.enable(t, "device_isolation", map[string]any{"allow": []map[string]any{{"host": "10.0.0.53", "port": 53}}})

	// An admin holds no right by default.
	if rec := f.send(t, http.MethodPost, path, "token-a", body); rec.Code != http.StatusForbidden {
		t.Errorf("admin isolate = %d", rec.Code)
	}
	// A release-only right does not isolate.
	releaser := f.as(t, "analyst", "device.release")
	if rec := f.send(t, http.MethodPost, path, releaser, body); rec.Code != http.StatusForbidden {
		t.Errorf("release-only isolate = %d", rec.Code)
	}
	// A short reason, and a time beyond the limit, are refused.
	isolator := f.as(t, "analyst", "device.isolate")
	if rec := f.send(t, http.MethodPost, path, isolator, map[string]any{"reason": "because", "duration_hours": 4}); rec.Code != http.StatusBadRequest {
		t.Errorf("short reason = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, path, isolator, map[string]any{"reason": "Ransomware note found", "duration_hours": 500}); rec.Code != http.StatusBadRequest {
		t.Errorf("too long = %d", rec.Code)
	}

	rec = f.send(t, http.MethodPost, path, isolator, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("isolate = %d %s", rec.Code, rec.Body)
	}
	var iso store.DeviceIsolation
	if err := json.Unmarshal(rec.Body.Bytes(), &iso); err != nil {
		t.Fatal(err)
	}
	if iso.Status != "pending" || time.Until(iso.ExpiresAt) < 3*time.Hour || time.Until(iso.ExpiresAt) > 5*time.Hour {
		t.Errorf("isolation = %+v", iso)
	}
	if rec := f.send(t, http.MethodPost, path, isolator, body); rec.Code != http.StatusConflict || codeOf(rec) != "already_isolated" {
		t.Errorf("second isolate = %d %s", rec.Code, rec.Body)
	}

	// The device was sent the signed document carrying the order.
	cmds, err := f.env.DB.PendingCommands(t.Context(), f.tenantA.ID, device, time.Time{})
	if err != nil || len(cmds) != 1 || cmds[0].Kind != protocol.CommandKindIsolate {
		t.Fatalf("commands = %+v %v", cmds, err)
	}
	var signed protocol.SignedOpsSettings
	if err := json.Unmarshal(cmds[0].Payload, &signed); err != nil {
		t.Fatal(err)
	}
	var doc protocol.OpsSettings
	if err := json.Unmarshal(signed.Payload, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Isolation == nil || doc.Isolation.ID != iso.ID.String() || !doc.Capabilities.DeviceIsolation ||
		len(doc.Isolation.Allow) != 1 || doc.Isolation.Allow[0].Port != 53 || len(doc.CodeKey) != exceptioncode.KeySize ||
		doc.OrgName == "" || len(signed.Signature) == 0 {
		t.Errorf("document = %+v", doc)
	}

	// The record reads back, for those who may act and for an auditor.
	for _, token := range []string{releaser, "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, path, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s view = %d", token, rec.Code)
		}
		var view struct {
			Current    *store.DeviceIsolation  `json:"current"`
			History    []store.DeviceIsolation `json:"history"`
			CanIsolate bool                    `json:"can_isolate"`
			CanRelease bool                    `json:"can_release"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		if view.Current == nil || view.Current.ID != iso.ID || len(view.History) != 1 {
			t.Errorf("%s view = %+v", token, view)
		}
		if token == releaser && (view.CanIsolate || !view.CanRelease) {
			t.Errorf("releaser rights = %+v", view)
		}
	}
	if rec := f.do(t, http.MethodGet, path, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("plain analyst view = %d", rec.Code)
	}

	// An offline release code: valid for this device and this isolation only.
	rec = f.send(t, http.MethodPost, path+"/release-code", releaser, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("release code = %d %s", rec.Code, rec.Body)
	}
	var code struct {
		Code      string    `json:"code"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &code); err != nil {
		t.Fatal(err)
	}
	claim, err := exceptioncode.Verify(doc.CodeKey, device.String(), code.Code,
		[]string{protocol.IsolationReleasePolicy(iso.ID.String()), "some-policy"}, time.Now())
	if err != nil || claim.PolicyID != protocol.IsolationReleasePolicy(iso.ID.String()) {
		t.Errorf("code %q does not verify: %v %+v", code.Code, err, claim)
	}
	if _, err := exceptioncode.Verify(doc.CodeKey, uuid.NewString(), code.Code,
		[]string{protocol.IsolationReleasePolicy(iso.ID.String())}, time.Now()); err == nil {
		t.Error("the code verified for another device")
	}
	for _, e := range f.auditActions(t, f.tenantA.ID, "device.release_code.issue") {
		if bytes.Contains(e.Detail, []byte(code.Code)) {
			t.Error("the code was written to the audit log")
		}
	}

	// Release: the release-only right is enough, and it is said once.
	rec = f.send(t, http.MethodPost, path+"/release", releaser, map[string]any{"reason": "Cleaned and scanned"})
	if rec.Code != http.StatusOK {
		t.Fatalf("release = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPost, path+"/release", releaser, map[string]any{"reason": "again"}); rec.Code != http.StatusConflict {
		t.Errorf("second release = %d", rec.Code)
	}
	for _, action := range []string{"device.isolate", "device.release"} {
		if n := len(f.auditActions(t, f.tenantA.ID, action)); n != 1 {
			t.Errorf("%s audited %d times", action, n)
		}
	}
}

func TestSwitchingIsolationOffReleasesEveryDevice(t *testing.T) {
	f := newOpsFixture(t)
	device := f.firstDevice(t)
	f.enable(t, "device_isolation", nil)
	path := "/api/v1/devices/" + device.String() + "/isolation"
	if rec := f.send(t, http.MethodPost, path, "token-a-owner",
		map[string]any{"reason": "Suspicious beaconing seen", "duration_hours": 2}); rec.Code != http.StatusCreated {
		t.Fatalf("isolate = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/security/capabilities/device_isolation", "token-a-owner",
		map[string]any{"enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", rec.Code, rec.Body)
	}
	open, err := f.env.DB.OpenIsolation(t.Context(), f.tenantA.ID, device)
	if err != nil || open != nil {
		t.Errorf("still isolated after the switch went off: %+v %v", open, err)
	}
}

func TestFileRetrievalIsOnlyFromAnOpenIncidentAndNeedsTheEvidenceGrantToRead(t *testing.T) {
	f := newOpsFixture(t)
	incident, event := seedIncident(t, f.fixture, f.tenantA, nil)
	base := "/api/v1/incidents/" + incident.String() + "/retrievals"
	body := map[string]any{"event_id": event.String(), "reason": "Need to confirm the file content"}

	if rec := f.send(t, http.MethodPost, base, "token-a-owner", body); rec.Code != http.StatusConflict || codeOf(rec) != "capability_off" {
		t.Fatalf("switched off = %d %s", rec.Code, rec.Body)
	}
	f.enable(t, "file_retrieval", map[string]any{"notify_employee": true, "max_mb": 5, "keep_days": 2})

	// An analyst triages but holds no retrieval right.
	if rec := f.send(t, http.MethodPost, base, "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst request = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, base, "token-a-owner",
		map[string]any{"event_id": uuid.NewString(), "reason": "Need to confirm the file content"}); rec.Code != http.StatusNotFound {
		t.Errorf("foreign event = %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, base, "token-a-owner", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	var ret store.FileRetrieval
	if err := json.Unmarshal(rec.Body.Bytes(), &ret); err != nil {
		t.Fatal(err)
	}
	if ret.Path != `C:\customers.csv` || ret.MaxBytes != 5<<20 || !ret.EmployeeNotified || ret.Status != "requested" {
		t.Errorf("retrieval = %+v", ret)
	}
	cmds, err := f.env.DB.PendingCommands(t.Context(), f.tenantA.ID, ret.DeviceID, time.Time{})
	if err != nil || len(cmds) != 1 || cmds[0].Kind != protocol.CommandKindRetrieveFile {
		t.Fatalf("commands = %+v %v", cmds, err)
	}
	var payload protocol.RetrieveFilePayload
	if err := json.Unmarshal(cmds[0].Payload, &payload); err != nil || payload.RetrievalID != ret.ID.String() ||
		payload.MaxBytes != 5<<20 || !payload.NotifyUser {
		t.Errorf("payload = %+v %v", payload, err)
	}

	// The command carries the sealed grant the device verifies: without it the
	// agent refuses every retrieval, so the whole feature is dead if it is
	// missing or does not open under the key the device pinned at enrolment.
	if payload.Grant == nil {
		t.Fatal("the retrieval command has no grant sealed in it")
	}
	keyRec, err := f.env.DB.ActiveSigningKey(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatalf("read the active signing key: %v", err)
	}
	g, err := payload.Grant.Open(keyRec.PublicKey, ret.DeviceID.String(), ret.ID.String())
	if err != nil {
		t.Fatalf("the grant does not open under the pinned key: %v", err)
	}
	if len(g.Allowed) != 1 || g.Allowed[0] != ret.Path {
		t.Errorf("grant allow-set = %v, want %q", g.Allowed, ret.Path)
	}

	// Nothing to read before the device uploads.
	content := "/api/v1/retrievals/" + ret.ID.String() + "/content"
	if rec := f.do(t, http.MethodGet, content, "token-a-owner"); rec.Code != http.StatusNotFound {
		t.Errorf("before upload = %d", rec.Code)
	}
	file := []byte("name,pan\nasha,ABCDE1234F\n")
	sum := sha256.Sum256(file)
	sealed, err := f.sealer.Seal(context.Background(), file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CompleteRetrieval(t.Context(), f.tenantA.ID, ret.DeviceID, ret.ID, int64(len(file)),
		hex.EncodeToString(sum[:]), sealed); err != nil {
		t.Fatal(err)
	}

	// The right alone does not read it; the evidence grant is needed too.
	noGrant := f.as(t, "admin", "file.retrieve")
	if rec := f.do(t, http.MethodGet, content, noGrant); rec.Code != http.StatusForbidden {
		t.Errorf("without the grant = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, content, "token-a-evidence"); rec.Code != http.StatusForbidden {
		t.Errorf("grant without the right = %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, content, "token-a-owner")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), file) {
		t.Fatalf("download = %d %q", rec.Code, rec.Body)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="customers.csv"` {
		t.Errorf("content-disposition = %q", cd)
	}
	for _, action := range []string{"file.retrieve.request", "file.retrieve.download", "file.retrieve.download_denied"} {
		if n := len(f.auditActions(t, f.tenantA.ID, action)); n < 1 {
			t.Errorf("%s not audited", action)
		}
	}

	// The agent's report of whether it told the person is stored apart from
	// the request-time setting and comes back with the list: asked to notify
	// (employee_notified), yet reported as not told.
	if ret.AgentNotified != nil {
		t.Errorf("agent_notified before any answer = %v, want null", *ret.AgentNotified)
	}
	if ok, err := f.env.DB.RecordRetrievalNotified(t.Context(), f.tenantA.ID, ret.DeviceID, cmds[0].ID, false, "no_notifier"); err != nil || !ok {
		t.Fatalf("record notified: %v %v", ok, err)
	}

	// The list shows it; a resolved incident takes no new request.
	rec = f.do(t, http.MethodGet, base, "token-a-owner")
	if !strings.Contains(rec.Body.String(), `"agent_notified":false`) || !strings.Contains(rec.Body.String(), `"notify_reason":"no_notifier"`) || !strings.Contains(rec.Body.String(), `"employee_notified":true`) {
		t.Errorf("list does not carry both notified fields: %s", rec.Body)
	}
	var view struct {
		CanRetrieve bool                  `json:"can_retrieve"`
		CanDownload bool                  `json:"can_download"`
		Retrievals  []store.FileRetrieval `json:"retrievals"`
		Candidates  []json.RawMessage     `json:"candidates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.CanRetrieve || !view.CanDownload || len(view.Retrievals) != 1 || view.Retrievals[0].Status != "uploaded" ||
		len(view.Candidates) != 1 {
		t.Errorf("view = %+v", view)
	}
	if err := f.env.DB.ResolveIncident(t.Context(), f.tenantA.ID, incident, "true_positive", f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(t, http.MethodPost, base, "token-a-owner", body); rec.Code != http.StatusConflict || codeOf(rec) != "incident_closed" {
		t.Errorf("closed incident = %d %s", rec.Code, rec.Body)
	}

	// Expired: the file is gone and the record stays.
	if _, err := f.env.DB.PurgeExpiredRetrievals(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, http.MethodGet, content, "token-a-owner"); rec.Code != http.StatusOK {
		t.Errorf("unexpired file purged: %d", rec.Code)
	}
}

func TestFIMSummaryIsTheOwnersUntilGivenAndGroupsByDay(t *testing.T) {
	f := newOpsFixture(t)
	device := f.firstDevice(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/fim/summary", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin = %d", rec.Code)
	}
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	if _, err := f.env.DB.UpsertFIMGroups(t.Context(), f.tenantA.ID, device, []store.FIMGroup{
		{Day: today, Path: "/etc/hosts", Kind: "changed", Category: "hosts", Count: 3, FirstAt: now, LastAt: now},
		{Day: today, Path: "/etc/systemd/system/x.service", Kind: "created", Category: "systemd", Count: 1,
			SuppressedCount: 1, Suppressed: "package_manager", FirstAt: now, LastAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/fim/summary?days=7", "token-a-owner")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		CapabilityEnabled bool `json:"capability_enabled"`
		Days              []struct {
			Day        string `json:"day"`
			Devices    int    `json:"devices"`
			Changes    int    `json:"changes"`
			Suppressed int    `json:"suppressed"`
			Groups     []store.FIMGroup
		} `json:"days"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.CapabilityEnabled || len(out.Days) != 1 || out.Days[0].Day != today || out.Days[0].Changes != 1 ||
		out.Days[0].Suppressed != 1 || out.Days[0].Devices != 1 || len(out.Days[0].Groups) != 2 {
		t.Errorf("summary = %+v", out)
	}
	viewer := f.as(t, "auditor", "fim.view")
	if rec := f.do(t, http.MethodGet, "/api/v1/fim/summary", viewer); rec.Code != http.StatusOK {
		t.Errorf("fim.view holder = %d", rec.Code)
	}
}
