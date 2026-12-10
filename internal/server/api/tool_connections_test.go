package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// A fake SentinelOne console: one agent named like the fixture's enrolled
// device, one open threat, and the disconnect action, recorded.
type fakeS1 struct {
	srv          *httptest.Server
	mu           sync.Mutex
	disconnected []string
}

func newFakeS1(t *testing.T) *fakeS1 {
	f := &fakeS1{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiToken s1-secret-token" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"title":"Authentication Failed","detail":"Authentication Failed"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/web/api/v2.1/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{
				"id": "s1-agent-1", "computerName": "ALPHA-LAPTOP", "osName": "Windows 11",
				"networkStatus": "connected", "activeThreats": 1}},
				"pagination": map[string]any{"nextCursor": nil, "totalItems": 1}})
		case "/web/api/v2.1/threats":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "t1",
				"agentRealtimeInfo": map[string]any{"agentId": "s1-agent-1"},
				"threatInfo":        map[string]any{"threatName": "mimikatz.exe", "confidenceLevel": "malicious"}}},
				"pagination": map[string]any{"nextCursor": nil}})
		case "/web/api/v2.1/agents/actions/disconnect":
			var body struct {
				Filter struct {
					IDs []string `json:"ids"`
				} `json:"filter"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.disconnected = append(f.disconnected, body.Filter.IDs...)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"affected": 1}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeS1) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.disconnected...)
}

func TestConnectedEDRReadMapApproveAndContain(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
		o.SIEMReach = siem.ReachPrivate
	})
	ctx := context.Background()
	owner, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	// Containment is an operations permission: an owner's by default, never
	// an administrator's. A second owner is the second person.
	owner2, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "owner2@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner2"] = tenancy.Principal{UserID: owner2.ID, TenantID: f.tenantA.ID, Email: owner2.Email, Role: "owner"}

	s1 := newFakeS1(t)
	put := func(body map[string]any) *httptest.ResponseRecorder {
		return f.sendJSON(t, http.MethodPut, "/api/v1/integrations/tools", "token-a", body)
	}

	// No credential, no connection.
	if rec := put(map[string]any{"kind": "sentinelone", "name": "s1", "url": s1.srv.URL}); rec.Code != http.StatusBadRequest {
		t.Fatalf("save without a token = %d %s", rec.Code, rec.Body)
	}
	// An analyst cannot save one.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/integrations/tools", "token-a-analyst",
		map[string]any{"kind": "sentinelone", "name": "s1", "url": s1.srv.URL, "secret": "x"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst save = %d", rec.Code)
	}
	rec := put(map[string]any{"kind": "sentinelone", "name": "s1", "url": s1.srv.URL, "secret": "s1-secret-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "s1-secret-token") {
		t.Fatal("the credential came back in the response")
	}

	// Test, then read.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/test", "token-a", map[string]any{})
	if body := decode(t, rec.Body); body["ok"] != true {
		t.Fatalf("test = %v", body)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/sync", "token-a", map[string]any{})
	body := decode(t, rec.Body)
	if body["ok"] != true || body["result"].(map[string]any)["mapped"].(float64) != 1 {
		t.Fatalf("sync = %v", body)
	}

	var deviceID uuid.UUID
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id from devices where tenant_id = $1`, f.tenantA.ID).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/devices/"+deviceID.String()+"/integrations", "token-a-analyst")
	var dev struct {
		Assets []store.ToolAsset `json:"assets"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dev)
	if len(dev.Assets) != 1 || dev.Assets[0].Risk != "high" || dev.Assets[0].MatchedBy != "hostname" || dev.Assets[0].ConnectionKind != "sentinelone" {
		t.Fatalf("device enrichment = %s", rec.Body)
	}
	if risk, kind, err := f.env.DB.EDRDeviceRisk(ctx, f.tenantA.ID, deviceID); err != nil || risk != "high" || kind != "sentinelone" {
		t.Errorf("EDR risk for scoring = %q %q %v", risk, kind, err)
	}

	// Another tenant sees nothing.
	rec = f.do(t, http.MethodGet, "/api/v1/integrations/tools", "token-b")
	if strings.Contains(rec.Body.String(), `"s1"`) {
		t.Fatalf("tenant B sees tenant A's connection: %s", rec.Body)
	}

	// Containment is off until an admin allows it.
	action := map[string]any{"external_id": "s1-agent-1", "action": "isolate", "reason": "credential theft on this laptop"}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/actions", "token-a-owner", action); rec.Code != http.StatusConflict {
		t.Fatalf("action with containment off = %d %s", rec.Code, rec.Body)
	}
	// Re-saved without the credential: the stored one is kept.
	if rec := put(map[string]any{"kind": "sentinelone", "name": "s1", "url": s1.srv.URL, "actions_enabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("enable actions = %d %s", rec.Code, rec.Body)
	}
	// An administrator without device.isolate cannot ask.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/actions", "token-a", action); rec.Code != http.StatusForbidden {
		t.Fatalf("admin request = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/actions", "token-a-owner", action)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	approval := decode(t, rec.Body)["approval_id"].(string)
	if len(s1.calls()) != 0 {
		t.Fatal("the EDR was called before a second person approved")
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("self-approval = %d", rec.Code)
	}
	if len(s1.calls()) != 0 {
		t.Fatal("a refused approval reached the EDR")
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-owner2",
		map[string]any{"note": "confirmed with the SOC"}); rec.Code != http.StatusOK {
		t.Fatalf("owner approval = %d %s", rec.Code, rec.Body)
	}
	if got := s1.calls(); len(got) != 1 || got[0] != "s1-agent-1" {
		t.Fatalf("disconnect calls = %v", got)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/integrations/tools/s1/actions", "token-a")
	var acts struct {
		Actions []store.EDRAction `json:"actions"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &acts)
	if len(acts.Actions) != 1 || acts.Actions[0].Status != "sent" || acts.Actions[0].ApprovedBy == nil {
		t.Fatalf("actions = %s", rec.Body)
	}

	// Audited: the configuration, the request and the action itself.
	var n int
	if err := f.env.AdminConn(t).QueryRow(ctx, `select count(*) from audit_log where tenant_id = $1
		and action in ('integration.configure', 'edr.action.request', 'edr.action')`, f.tenantA.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 4 {
		t.Errorf("audit rows = %d, want the two saves, the request and the action", n)
	}
	var leaked int
	_ = f.env.AdminConn(t).QueryRow(ctx, `select count(*) from audit_log where detail::text like '%s1-secret-token%'`).Scan(&leaked)
	if leaked != 0 {
		t.Error("the credential is in the audit log")
	}

	// The health page lists it (a save resets health to pending until the
	// next read); the Zabbix pull reads the items.
	f.sendJSON(t, http.MethodPost, "/api/v1/integrations/tools/s1/sync", "token-a", map[string]any{})
	// One health list for every integration (store.ListIntegrationHealth):
	// the connected tool is a row in it beside the rest.
	rec = f.do(t, http.MethodGet, "/api/v1/integrations/health", "token-a")
	if !strings.Contains(rec.Body.String(), `"name":"s1 (sentinelone)"`) || !strings.Contains(rec.Body.String(), `"category":"EDR"`) ||
		!strings.Contains(rec.Body.String(), `"state":"ok"`) {
		t.Errorf("health = %s", rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/monitoring/zabbix", "token-a-analyst")
	if !strings.Contains(rec.Body.String(), `"dssone.edr.high_risk_devices":"1"`) || !strings.Contains(rec.Body.String(), `"dssone.devices.total":"1"`) {
		t.Errorf("zabbix items = %s", rec.Body)
	}

	// Deleting removes what it read.
	if rec := f.do(t, http.MethodDelete, "/api/v1/integrations/tools/s1", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d", rec.Code)
	}
	if risk, _, _ := f.env.DB.EDRDeviceRisk(ctx, f.tenantA.ID, deviceID); risk != "" {
		t.Errorf("risk after delete = %q", risk)
	}
}

func TestToolAddressesAreChecked(t *testing.T) {
	f := newFixture(t) // public reach
	for _, body := range []map[string]any{
		{"kind": "sentinelone", "name": "a1", "url": "https://127.0.0.1", "secret": "x"},
		{"kind": "sentinelone", "name": "a2", "url": "https://169.254.169.254", "secret": "x"},
		{"kind": "mde", "name": "a3", "url": "https://evil.example", "secret": "x",
			"config": map[string]any{"directory_id": "11111111-1111-1111-1111-111111111111", "client_id": "22222222-2222-2222-2222-222222222222"}},
		{"kind": "zabbix", "name": "a4", "url": "localhost:10051", "config": map[string]any{"zabbix_host": "dss"}},
		{"kind": "vcenter", "name": "a5", "url": "https://vc.example", "secret": "x", "config": map[string]any{"username": "u"}, "actions_enabled": true},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/integrations/tools", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%v saved: %d %s", body["name"], rec.Code, rec.Body)
		}
	}
}

func TestNewSIEMAndTicketingKindsAreAccepted(t *testing.T) {
	f := newFixture(t)
	for _, d := range []map[string]any{
		{"name": "elastic", "kind": "elastic", "url": "https://es.example.com:9243", "secret": "aWQ6a2V5", "enabled": false},
		{"name": "qradar", "kind": "qradar", "url": "qradar.example.com:6514", "config": map[string]any{"tls": true}, "enabled": false},
		{"name": "wazuh", "kind": "wazuh", "url": "wazuh.example.com:514", "enabled": false},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", d); rec.Code != http.StatusOK {
			t.Errorf("siem %s = %d %s", d["kind"], rec.Code, rec.Body)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a",
		map[string]any{"name": "es2", "kind": "elastic", "url": "https://es.example.com", "enabled": false}); rec.Code != http.StatusBadRequest {
		t.Errorf("elastic without a key = %d", rec.Code)
	}
	for _, d := range []map[string]any{
		{"name": "fresh", "kind": "freshservice", "url": "https://acme.freshservice.com", "secret": "k",
			"config": map[string]any{"requester_email": "soc@alpha.example"}},
		{"name": "zen", "kind": "zendesk", "url": "https://acme.zendesk.com", "secret": "k",
			"config": map[string]any{"email": "agent@alpha.example"}, "auto_create": true},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing", "token-a", d); rec.Code != http.StatusOK {
			t.Errorf("ticketing %s = %d %s", d["kind"], rec.Code, rec.Body)
		}
	}
}
