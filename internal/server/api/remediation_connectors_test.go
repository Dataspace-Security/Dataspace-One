package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// Discovery remediation, given a cloud connector's finding, routes it to the
// connector's own actions: a device action is refused, the connector's
// remediate switch decides whether anything is eligible, a run removes the
// public link through the provider, and the finding's remediation history
// is the connector's record.
func TestRemediationRoutesConnectorFindingsToTheConnector(t *testing.T) {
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
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/connectors", "token-a",
		map[string]any{"kind": "m365", "name": "Microsoft 365", "config": cfg, "secret": "graph-client-secret"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	var c store.Connector
	_ = json.Unmarshal(rec.Body.Bytes(), &c)
	if ran, err := connectors.NewWorker(svc, "api-test").SyncOne(ctx, f.tenantA.ID, c.ID); err != nil || !ran {
		t.Fatalf("worker: %v %v", ran, err)
	}
	var found struct {
		Findings []store.ConnectorFinding `json:"findings"`
	}
	_ = json.Unmarshal(f.do(t, http.MethodGet, "/api/v1/connectors/findings", "token-a").Body.Bytes(), &found)
	if len(found.Findings) != 1 {
		t.Fatalf("findings = %+v", found.Findings)
	}
	fid := found.Findings[0].ID.String()
	filter := map[string]any{"finding_ids": []string{fid}}

	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/remediation/preview", "token-a",
		map[string]any{"action": "encrypt", "filter": filter}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a device action on a cloud finding = %d %s", rec.Code, rec.Body)
	}
	preview := func() map[string]any {
		t.Helper()
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/remediation/preview", "token-a",
			map[string]any{"action": "remove_public_link", "filter": filter})
		if rec.Code != http.StatusOK {
			t.Fatalf("preview = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	pv := preview()
	if pv["source"] != "connector" || pv["eligible"].(float64) != 0 || !strings.Contains(mustJSON(t, pv["skipped"]), "monitor-only") {
		t.Fatalf("monitor-only preview = %v", pv)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "remove_public_link", "filter": filter, "reason": "public link to payroll data", "expect_count": 1,
	}); rec.Code != http.StatusConflict || len(*deleted) != 0 {
		t.Fatalf("run while monitor-only = %d %s", rec.Code, rec.Body)
	}

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/connectors/"+c.ID.String(), "token-a",
		map[string]any{"name": "Microsoft 365", "config": cfg, "remediate": true}); rec.Code != http.StatusOK {
		t.Fatalf("turn remediation on = %d %s", rec.Code, rec.Body)
	}
	if pv = preview(); pv["eligible"].(float64) != 1 {
		t.Fatalf("preview with remediation on = %v", pv)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/remediation/run", "token-a-analyst", map[string]any{
		"action": "remove_public_link", "filter": filter, "reason": "public link to payroll data", "expect_count": 1,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst run = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "remove_public_link", "filter": filter, "reason": "public link to payroll data", "expect_count": 1,
	})
	if rec.Code != http.StatusOK || len(*deleted) != 1 || decode(t, rec.Body)["done"].(float64) != 1 {
		t.Fatalf("run = %d %s deleted %v", rec.Code, rec.Body, *deleted)
	}

	hist := decode(t, f.do(t, http.MethodGet, "/api/v1/findings/"+fid+"/remediation", "token-a-analyst").Body)
	acts, _ := hist["connector_actions"].([]any)
	if hist["source"] != "connector" || len(acts) != 1 || acts[0].(map[string]any)["action"] != "remove_public_link" {
		t.Fatalf("finding history = %v", hist)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "discovery.remediate.connector")); n != 1 {
		t.Errorf("discovery.remediate.connector audited %d times", n)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "connector.remediate")); n != 1 {
		t.Errorf("connector.remediate audited %d times", n)
	}

	// The owner workflow: the provider names the owner by address; the
	// connector's notify_owner is what asking them means (no mail relay on
	// this fixture, so it says so rather than pretending).
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/cleanup-tasks", "token-a", map[string]any{"action": "delete", "finding_ids": []string{fid}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"notify_owner"`) ||
		!strings.Contains(rec.Body.String(), "mail relay") {
		t.Fatalf("owner workflow = %d %s", rec.Code, rec.Body)
	}
}
