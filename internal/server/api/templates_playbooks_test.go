package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func playbookDoc(names ...string) map[string]any {
	var pbs []any
	for _, n := range names {
		pbs = append(pbs, map[string]any{
			"name": n, "enabled": true, "triggers": []string{"opened"}, "min_severity": "high",
			"steps": []any{
				map[string]any{"type": "notify", "route_kind": "slack"},
				map[string]any{"type": "tag", "tag": "partner-soc"},
			},
		})
	}
	return map[string]any{"kind": "dssone.playbooks/v1", "playbooks": pbs}
}

// Workflow templates: a playbook template names a notification route by its
// kind, refuses steps that name what only the customer has, resolves against
// each customer, and is adopted and upgraded like a policy template.
func TestPlaybookTemplateResolvesPerCustomer(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db := f.env.DB
	if err := db.SetPartner(ctx, f.tenantB.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	var staffID string
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id::text from users where tenant_id = $1 and email = 'admin@beta.example'`,
		f.tenantB.ID).Scan(&staffID); err != nil {
		t.Fatal(err)
	}
	f.sendJSON(t, http.MethodPut, "/api/v1/partner/staff/"+staffID, "token-b", map[string]any{"role": "partner_admin", "all_customers": true})
	code := decode(t, f.sendJSON(t, http.MethodPost, "/api/v1/partner-access/codes", "token-a", map[string]any{"max_role": "analyst"}).Body)["code"].(string)
	f.sendJSON(t, http.MethodPost, "/api/v1/partner/links", "token-b", map[string]any{"code": code})

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates", "token-b",
		map[string]any{"kind": "playbooks", "name": "SOC response"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	tid := decode(t, rec.Body)["id"].(string)

	assign := playbookDoc("Escalate")
	assign["playbooks"].([]any)[0].(map[string]any)["steps"] = []any{map[string]any{"type": "assign"}}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": assign}); rec.Code != http.StatusBadRequest {
		t.Fatalf("assign step allowed = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": playbookDoc("Page SOC", "Old rule"), "overridable": []string{"enabled", "stage"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a policy field overridable in a playbook template = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": playbookDoc("Page SOC", "Old rule"), "overridable": []string{"enabled"}}); rec.Code != http.StatusCreated {
		t.Fatalf("v1 = %d %s", rec.Code, rec.Body)
	}

	adopt := func(mode string, body map[string]any) (int, string) {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner-templates/"+tid+"/adopt?mode="+mode, "token-a", body)
		return rec.Code, rec.Body.String()
	}
	// No Slack channel yet: the plan says so and nothing applies.
	if c, body := adopt("plan", map[string]any{}); c != http.StatusOK || !strings.Contains(body, "you have no slack notification channel") {
		t.Fatalf("plan without slack = %d %s", c, body)
	}
	if _, err := db.CreateNotificationRoute(ctx, store.NotificationRoute{TenantID: f.tenantA.ID, Kind: "slack",
		Destination: "#soc", Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	c, body := adopt("apply", map[string]any{"overrides": map[string]any{"Old rule": map[string]any{"enabled": false}}})
	if c != http.StatusOK || !strings.Contains(body, "your slack channel (#soc)") {
		t.Fatalf("adopt = %d %s", c, body)
	}
	pbs, _ := db.ListPlaybooks(ctx, f.tenantA.ID)
	enabled := map[string]bool{}
	for _, pb := range pbs {
		enabled[pb.Name] = pb.Enabled
		if pb.Name == "Page SOC" && !strings.Contains(string(pb.Steps), "route_id") {
			t.Fatalf("the notify step was not resolved: %s", pb.Steps)
		}
	}
	if !enabled["Page SOC"] || enabled["Old rule"] {
		t.Fatalf("after adopt: %v", enabled)
	}

	// v2 drops "Old rule" and keeps "Page SOC": the dropped one is kept, off.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": playbookDoc("Page SOC"), "overridable": []string{"enabled"}}); rec.Code != http.StatusCreated {
		t.Fatalf("v2 = %d", rec.Code)
	}
	if c, body := adopt("apply", map[string]any{"version": 2}); c != http.StatusOK || !strings.Contains(body, `"dropped":["Old rule"]`) {
		t.Fatalf("adopt v2 = %d %s", c, body)
	}
	pbs, _ = db.ListPlaybooks(ctx, f.tenantA.ID)
	if len(pbs) != 2 {
		t.Fatalf("playbooks after v2: %d", len(pbs))
	}
}
