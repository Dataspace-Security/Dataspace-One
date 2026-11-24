package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (f *fixture) send(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// fakeServiceNow answers the Table API's create for the API tests; the
// ticketing package's own tests cover the wire in detail.
func fakeServiceNow(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	var mu sync.Mutex
	creates := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident" {
			mu.Lock()
			creates++
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
				"sys_id": "0123456789abcdef0123456789abcdef", "number": "INC0010023", "state": "1",
			}})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &creates
}

func privateFixture(t *testing.T) *fixture {
	return newFixtureWithOptions(t, func(o *api.Options) {
		o.SIEMReach = siem.ReachPrivate
		o.ConsoleURL = "https://console.example"
	})
}

func TestANativeTicketingDestinationNeedsItsCredentialAndNeverShowsIt(t *testing.T) {
	f := privateFixture(t)
	sn, creates := fakeServiceNow(t)

	base := map[string]any{
		"name": "snow", "kind": "servicenow", "url": sn.URL,
		"config":      map[string]any{"auth": "basic", "username": "svc.dssone"},
		"auto_create": true, "min_severity": "high", "on_external_resolve": "resolve",
	}
	if rec := f.putTicketing(t, "token-a", base); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "password") {
		t.Fatalf("no credential: %d %s", rec.Code, rec.Body)
	}
	bad := map[string]any{}
	for k, v := range base {
		bad[k] = v
	}
	bad["config"] = map[string]any{"auth": "basic"}
	bad["secret"] = "pw"
	if rec := f.putTicketing(t, "token-a", bad); rec.Code != http.StatusBadRequest {
		t.Errorf("config without a user name: %d", rec.Code)
	}
	webhookAuto := map[string]any{"name": "hook", "url": sn.URL, "auto_create": true}
	if rec := f.putTicketing(t, "token-a", webhookAuto); rec.Code != http.StatusBadRequest {
		t.Errorf("a webhook was allowed to auto-create: %d", rec.Code)
	}

	base["secret"] = "the-password"
	if rec := f.putTicketing(t, "token-a", base); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	// A re-save without the secret keeps it.
	delete(base, "secret")
	if rec := f.putTicketing(t, "token-a", base); rec.Code != http.StatusOK {
		t.Fatalf("re-save: %d %s", rec.Code, rec.Body)
	}
	list := f.do(t, http.MethodGet, "/api/v1/ticketing", "token-a")
	if strings.Contains(list.Body.String(), "the-password") {
		t.Fatal("the credential came back")
	}
	if !strings.Contains(list.Body.String(), `"kind":"servicenow"`) {
		t.Errorf("list = %s", list.Body)
	}

	// An analyst files an incident: the key comes back and the incident
	// list links it. A second click returns the same record.
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	rec := f.createTicket(t, "token-a-analyst", incidentID.String(), map[string]any{"destination": "snow"})
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["ok"] != true || out["external_key"] != "INC0010023" {
		t.Fatalf("create ticket: %s", rec.Body)
	}
	rec = f.createTicket(t, "token-a-analyst", incidentID.String(), map[string]any{"destination": "snow"})
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["existing"] != true || *creates != 1 {
		t.Errorf("second click: %s (creates %d)", rec.Body, *creates)
	}
	incs := f.do(t, http.MethodGet, "/api/v1/incidents", "token-a")
	if !strings.Contains(incs.Body.String(), `"external_key":"INC0010023"`) ||
		!strings.Contains(incs.Body.String(), `/nav_to.do?uri=incident.do`) {
		t.Errorf("incident list does not link the record: %s", incs.Body)
	}
}

func TestSentinelDestinationValidation(t *testing.T) {
	f := newFixture(t)
	good := map[string]any{
		"name": "sentinel", "kind": "sentinel", "url": "https://dssone-dce.centralindia-1.ingest.monitor.azure.com",
		"config": map[string]any{
			"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			"dcr_immutable_id": "dcr-0123456789abcdef0123456789abcdef",
		},
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/siem", "token-a", good); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "client secret") {
		t.Fatalf("no secret: %d %s", rec.Code, rec.Body)
	}
	good["secret"] = "entra-client-secret"
	rec := f.send(t, http.MethodPut, "/api/v1/siem", "token-a", good)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "entra-client-secret") || !strings.Contains(rec.Body.String(), "Custom-DSSOneEvents_CL") {
		t.Errorf("saved = %s", rec.Body)
	}
	good["config"] = map[string]any{"tenant_id": "contoso.onmicrosoft.com", "client_id": "x", "dcr_immutable_id": "y"}
	if rec := f.send(t, http.MethodPut, "/api/v1/siem", "token-a", good); rec.Code != http.StatusBadRequest {
		t.Errorf("bad config: %d", rec.Code)
	}
}

func TestPlaybooksAreAdministeredAndValidated(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{
		"name": "Critical USB", "triggers": []string{"opened"}, "min_severity": "high", "channels": []string{"usb"},
		"steps": []map[string]any{{"type": "tag", "tag": "usb"}},
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/playbooks", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst created a playbook: %d", rec.Code)
	}
	body["steps"] = []map[string]any{{"type": "notify", "route_id": uuid.NewString()}}
	if rec := f.send(t, http.MethodPost, "/api/v1/playbooks", "token-a", body); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "no such notification channel") {
		t.Errorf("unknown route: %d %s", rec.Code, rec.Body)
	}
	body["steps"] = []map[string]any{{"type": "isolate"}}
	if rec := f.send(t, http.MethodPost, "/api/v1/playbooks", "token-a", body); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "device actions") {
		t.Errorf("device action: %d %s", rec.Code, rec.Body)
	}
	body["steps"] = []map[string]any{{"type": "tag", "tag": "usb"}}
	rec := f.send(t, http.MethodPost, "/api/v1/playbooks", "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var pb map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pb)
	if rec := f.send(t, http.MethodPost, "/api/v1/playbooks", "token-a", body); rec.Code != http.StatusConflict {
		t.Errorf("duplicate name: %d", rec.Code)
	}
	list := f.do(t, http.MethodGet, "/api/v1/playbooks", "token-b")
	if strings.Contains(list.Body.String(), "Critical USB") {
		t.Error("another tenant sees the playbook")
	}
	if rec := f.send(t, http.MethodDelete, "/api/v1/playbooks/"+pb["id"].(string), "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant deleted it: %d", rec.Code)
	}
	if rec := f.send(t, http.MethodDelete, "/api/v1/playbooks/"+pb["id"].(string), "token-a", nil); rec.Code != http.StatusOK {
		t.Errorf("delete: %d", rec.Code)
	}
}

var cleanupLinkRe = regexp.MustCompile(`https://console\.example/cleanup#(\S+)`)

func TestCleanupTasksReachTheOwnerAndTheLinkNeedsNoAccount(t *testing.T) {
	f := privateFixture(t)
	ctx := context.Background()
	if _, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "priya@alpha.example", Role: "analyst"}); err != nil {
		t.Fatal(err)
	}
	devices, _ := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if _, err := f.env.DB.UpsertFindings(ctx, f.tenantA.ID, "g1", []store.IncomingFinding{{
		DeviceID: devices[0].ID, Path: `C:\Users\priya\Downloads\kyc-export.xlsx`, SizeBytes: 1 << 20,
		Label: "RESTRICTED", Matches: json.RawMessage(`{"aadhaar": 900}`), Datasets: json.RawMessage(`[]`),
	}}); err != nil {
		t.Fatal(err)
	}
	found, _ := f.env.DB.ListFindings(ctx, f.tenantA.ID, store.FindingFilter{})

	req := map[string]any{"finding_ids": []string{found[0].ID.String()}, "action": "delete", "notify": true}
	if rec := f.send(t, http.MethodPost, "/api/v1/cleanup-tasks", "token-a-auditor", req); rec.Code != http.StatusForbidden {
		t.Errorf("auditor created tasks: %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, "/api/v1/cleanup-tasks", "token-a-analyst", req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"notified":1`) {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	mail, ok := f.mailer.last()
	if !ok || mail.To != "priya@alpha.example" {
		t.Fatalf("mail = %+v", mail)
	}
	m := cleanupLinkRe.FindStringSubmatch(mail.Body)
	if m == nil {
		t.Fatalf("no link: %s", mail.Body)
	}
	token := m[1]

	view := f.send(t, http.MethodPost, "/api/v1/cleanup/view", "", map[string]any{"token": token})
	if view.Code != http.StatusOK || !strings.Contains(view.Body.String(), "kyc-export.xlsx") ||
		strings.Contains(view.Body.String(), "priya@") {
		t.Fatalf("view: %d %s", view.Code, view.Body)
	}
	if bad := f.send(t, http.MethodPost, "/api/v1/cleanup/view", "", map[string]any{"token": token + "x"}); bad.Code != http.StatusNotFound {
		t.Errorf("a tampered token: %d", bad.Code)
	}
	done := f.send(t, http.MethodPost, "/api/v1/cleanup/confirm", "", map[string]any{"token": token, "note": "deleted"})
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), `"status":"done"`) {
		t.Fatalf("confirm: %d %s", done.Code, done.Body)
	}

	list := f.do(t, http.MethodGet, "/api/v1/cleanup-tasks?status=done", "token-a")
	if !strings.Contains(list.Body.String(), `"resolved_via":"owner"`) {
		t.Errorf("list = %s", list.Body)
	}
	entries, _ := f.env.DB.ListAuditEntries(ctx, f.tenantA.ID, store.AuditFilter{Action: "cleanup.owner_confirm"})
	if len(entries) != 1 || entries[0].ActorEmail != "priya@alpha.example" {
		t.Errorf("owner confirmation audit = %+v", entries)
	}
}
