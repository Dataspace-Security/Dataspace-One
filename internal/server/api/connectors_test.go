package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

const connectorSample = `customer,card number,expiry
Asha Rao,4556 7375 8689 9855,04/29
Ravi Iyer,5425 2334 3010 9903,11/28
Meena Das,4024 0071 8364 2390,02/27
`

// fakeGraphForAPI is a one-drive Microsoft Graph: payroll.csv, sensitive
// and shared by anonymous link.
func fakeGraphForAPI(t *testing.T) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	var deleted []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
		case r.URL.Path == "/v1.0/users":
			fmt.Fprint(w, `{"value":[{"id":"u1"}]}`)
		case r.URL.Path == "/v1.0/sites/root":
			fmt.Fprint(w, `{"id":"root"}`)
		case r.URL.Path == "/v1.0/users/asha@alpha.example/drive":
			fmt.Fprint(w, `{"id":"d1","name":"OneDrive"}`)
		case r.URL.Path == "/v1.0/drives/d1/root/delta":
			fmt.Fprintf(w, `{"value":[{"id":"i1","name":"payroll.csv","size":150,"cTag":"c1","file":{},"parentReference":{"path":"/drive/root:"}}],"@odata.deltaLink":"%s/v1.0/drives/d1/root/delta?token=z"}`, srv.URL)
		case r.URL.Path == "/v1.0/drives/d1/items/i1":
			fmt.Fprintf(w, `{"@microsoft.graph.downloadUrl":"%s/dl/i1"}`, srv.URL)
		case r.URL.Path == "/dl/i1":
			fmt.Fprint(w, connectorSample)
		case r.URL.Path == "/v1.0/drives/d1/items/i1/permissions":
			fmt.Fprint(w, `{"value":[{"id":"anon","roles":["read"],"link":{"scope":"anonymous"}}]}`)
		case strings.HasPrefix(r.URL.Path, "/v1.0/drives/d1/items/i1/permissions/") && r.Method == http.MethodDelete:
			deleted = append(deleted, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &deleted
}

func TestConnectorsAddSyncFindRemediateRemove(t *testing.T) {
	graph, deleted := fakeGraphForAPI(t)
	var svc *connectors.Service
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		svc = &connectors.Service{DB: env.DB, Sealer: o.Sealer,
			Env: connectors.Env{Reach: siem.ReachPrivate}.WithHosts(map[string]string{"login": graph.URL, "graph": graph.URL})}
		o.Connectors = svc
	})
	ctx := context.Background()
	cfg := map[string]any{"directory_id": "11111111-2222-3333-4444-555555555555",
		"client_id": "66666666-7777-8888-9999-000000000000", "users": []string{"asha@alpha.example"},
		"skip_sharepoint": true, "internal_domains": []string{"alpha.example"}}
	body := map[string]any{"kind": "m365", "name": "Microsoft 365", "config": cfg, "secret": "graph-client-secret"}

	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst add = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a",
		map[string]any{"kind": "m365", "name": "x", "config": map[string]any{"directory_id": "nope"}, "secret": "s"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad config = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a",
		map[string]any{"kind": "mysql", "name": "y", "config": map[string]any{"host": "db", "database": "d", "username": "u", "tables": []string{"a.b"}}, "secret": "s"}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "driver") {
		t.Fatalf("mysql = %d %s", rec.Code, rec.Body)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	var c store.Connector
	_ = json.Unmarshal(rec.Body.Bytes(), &c)
	if c.Remediate || c.Health != "pending" {
		t.Fatalf("a new connector must be monitor-only and pending: %+v", c)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a", body); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name = %d", rec.Code)
	}

	list := f.do(t, http.MethodGet, "/api/v1/connectors", "token-a")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "graph-client-secret") ||
		!strings.Contains(list.Body.String(), "after the fact") || strings.Contains(list.Body.String(), "secret_sealed") {
		t.Fatalf("list = %d %s", list.Code, list.Body)
	}
	if other := f.do(t, http.MethodGet, "/api/v1/connectors", "token-b"); strings.Contains(other.Body.String(), c.ID.String()) {
		t.Fatal("tenant B sees tenant A's connector")
	}

	if rec := f.do(t, http.MethodPost, "/api/v1/connectors/"+c.ID.String()+"/test", "token-a"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("test = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/connectors/"+c.ID.String()+"/sync", "token-a"); rec.Code != http.StatusAccepted {
		t.Fatalf("sync = %d", rec.Code)
	}
	if ran, err := connectors.NewWorker(svc, "api-test").SyncOne(ctx, f.tenantA.ID, c.ID); err != nil || !ran {
		t.Fatalf("worker: %v %v", ran, err)
	}

	// Every role that reads the inventory reads the exposure.
	fr := f.do(t, http.MethodGet, "/api/v1/connectors/findings?exposure=public", "token-a-analyst")
	var found struct {
		Findings []store.ConnectorFinding `json:"findings"`
	}
	_ = json.Unmarshal(fr.Body.Bytes(), &found)
	if fr.Code != http.StatusOK || len(found.Findings) != 1 || found.Findings[0].Exposure != "public" ||
		strings.Contains(fr.Body.String(), "4556") {
		t.Fatalf("findings = %d %s", fr.Code, fr.Body)
	}
	fid := found.Findings[0].ID.String()
	if inv := f.do(t, http.MethodGet, "/api/v1/findings", "token-a"); !strings.Contains(inv.Body.String(), `"source":"connector"`) {
		t.Fatalf("the inventory does not carry the connector's finding: %s", inv.Body)
	}
	if b := f.do(t, http.MethodGet, "/api/v1/connectors/findings", "token-b"); strings.Contains(b.Body.String(), fid) {
		t.Fatal("tenant B sees tenant A's finding")
	}
	// A cloud finding is not an endpoint clean-up task: asking its owner is
	// the connector's notify_owner, which a monitor-only connector refuses.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/cleanup-tasks", "token-a", map[string]any{"action": "delete", "finding_ids": []string{fid}}); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"owner_notices":[`) || !strings.Contains(rec.Body.String(), "monitor-only") ||
		!strings.Contains(rec.Body.String(), `"created":0`) {
		t.Fatalf("clean-up task for a cloud finding = %d %s", rec.Code, rec.Body)
	}

	act := "/api/v1/connectors/findings/" + fid + "/actions"
	if rec := f.sendJSON(t, http.MethodPost, act, "token-a", map[string]any{"action": "remove_public_link"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, act, "token-a-analyst", map[string]any{"action": "remove_public_link", "confirm": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst remediate = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, act, "token-a", map[string]any{"action": "remove_public_link", "confirm": true}); rec.Code != http.StatusConflict {
		t.Fatalf("monitor-only remediate = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors/findings/"+fid+"/actions", "token-b",
		map[string]any{"action": "remove_public_link", "confirm": true}); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B remediating A's finding = %d", rec.Code)
	}
	if len(*deleted) != 0 {
		t.Fatal("something was removed while monitor-only")
	}

	// Turn remediation on, keeping the stored secret (blank).
	upd := map[string]any{"name": "Microsoft 365", "config": cfg, "remediate": true}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/connectors/"+c.ID.String(), "token-a", upd); rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodPost, act, "token-a", map[string]any{"action": "remove_public_link", "confirm": true})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"done"`) || len(*deleted) != 1 {
		t.Fatalf("remediate = %d %s deleted %v", rec.Code, rec.Body, *deleted)
	}
	hist := f.do(t, http.MethodGet, "/api/v1/connectors/"+c.ID.String()+"/actions", "token-a")
	if !strings.Contains(hist.Body.String(), `"origin":"console"`) {
		t.Fatalf("history %s", hist.Body)
	}
	audit, err := f.env.DB.ListAuditEntries(ctx, f.tenantA.ID, store.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range audit {
		seen[e.Action] = true
		if strings.Contains(string(e.Detail), "graph-client-secret") {
			t.Fatalf("the credential reached the audit log: %s", e.Detail)
		}
	}
	for _, want := range []string{"connector.created", "connector.remediation_enabled", "connector.remediate", "connector.tested"} {
		if !seen[want] {
			t.Errorf("no %s audit row", want)
		}
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/connectors/"+c.ID.String(), "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B delete = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/connectors/"+c.ID.String(), "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d", rec.Code)
	}
	if fr := f.do(t, http.MethodGet, "/api/v1/connectors/findings", "token-a"); strings.Contains(fr.Body.String(), fid) {
		t.Fatal("findings outlived their connector")
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/connectors/"+uuid.NewString()+"/test", "token-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("test unknown = %d", rec.Code)
	}
}
