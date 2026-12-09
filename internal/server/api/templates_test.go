package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func partnerTemplateDoc(names ...string) map[string]any {
	var policies []any
	for i, n := range names {
		policies = append(policies, map[string]any{
			"name": n, "severity": "high", "eval_order": 10 + i, "enabled": true, "stage": "notify",
			"document": map[string]any{
				"match":  map[string]any{"channel": []string{"usb"}},
				"action": map[string]any{"verdict": "block"}}})
	}
	return map[string]any{"kind": "dssone.policies/v1", "policies": policies}
}

// PRD 45 templates end to end: a partner publishes a template, its linked
// customer adopts it with an override, an upgrade keeps the override and
// disables a policy the new version drops, a template cannot take over the
// customer's own policy, and an unlinked customer sees nothing.
func TestPartnerTemplatePublishAdoptUpgrade(t *testing.T) {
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
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/partner/staff/"+staffID, "token-b",
		map[string]any{"role": "partner_admin", "all_customers": true}); rec.Code != http.StatusOK {
		t.Fatalf("staff = %d %s", rec.Code, rec.Body)
	}

	// Before any link, A is offered nothing.
	if rec := f.do(t, http.MethodGet, "/api/v1/partner-templates", "token-a"); !strings.Contains(rec.Body.String(), `"templates":[]`) {
		t.Fatalf("unlinked customer sees %s", rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates", "token-b",
		map[string]any{"name": "Baseline", "description": "USB and print"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	tid := decode(t, rec.Body)["id"].(string)

	// A malformed version is refused; a good one becomes version 1.
	bad := partnerTemplateDoc("X")
	bad["policies"].([]any)[0].(map[string]any)["stage"] = "loud"
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": bad}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad version = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": partnerTemplateDoc("Tpl USB", "Tpl Old"), "overridable": []string{"stage"}}); rec.Code != http.StatusCreated {
		t.Fatalf("v1 = %d %s", rec.Code, rec.Body)
	}

	// Link A to B.
	code := decode(t, f.sendJSON(t, http.MethodPost, "/api/v1/partner-access/codes", "token-a",
		map[string]any{"max_role": "analyst"}).Body)["code"].(string)
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/links", "token-b", map[string]any{"code": code}); rec.Code != http.StatusOK {
		t.Fatalf("link = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/partner-templates", "token-a"); !strings.Contains(rec.Body.String(), "Baseline") {
		t.Fatalf("linked customer does not see the template: %s", rec.Body)
	}

	adopt := func(token, mode string, body map[string]any) (int, map[string]any) {
		t.Helper()
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner-templates/"+tid+"/adopt?mode="+mode, token, body)
		if rec.Code >= 500 {
			t.Fatalf("adopt %s = %d %s", mode, rec.Code, rec.Body)
		}
		return rec.Code, decode(t, rec.Body)
	}
	// Overriding a field the template does not allow is refused.
	if c, _ := adopt("token-a", "plan", map[string]any{"overrides": map[string]any{"Tpl USB": map[string]any{"severity": "low"}}}); c != http.StatusBadRequest {
		t.Fatalf("disallowed override = %d", c)
	}
	// An analyst cannot adopt.
	if c, _ := adopt("token-a-analyst", "apply", map[string]any{}); c != http.StatusForbidden {
		t.Fatalf("analyst adopt = %d", c)
	}
	c, out := adopt("token-a", "apply", map[string]any{"overrides": map[string]any{"Tpl USB": map[string]any{"stage": "simulate"}}})
	if c != http.StatusOK || out["version"] != float64(1) {
		t.Fatalf("adopt v1 = %d %v", c, out)
	}
	exported := f.exportPolicies(t, "token-a")
	stages := map[string]string{}
	for _, p := range exported["policies"].([]any) {
		m := p.(map[string]any)
		stage, _ := m["stage"].(string)
		stages[m["name"].(string)] = stage
	}
	if stages["Tpl USB"] != "simulate" || stages["Tpl Old"] != "notify" {
		t.Fatalf("after adopting, stages = %v", stages)
	}

	// Version 2 drops "Tpl Old" and adds "Tpl New"; the override carries.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": partnerTemplateDoc("Tpl USB", "Tpl New"), "overridable": []string{"stage"}, "notes": "replace Old"}); rec.Code != http.StatusCreated {
		t.Fatalf("v2 = %d", rec.Code)
	}
	c, out = adopt("token-a", "apply", map[string]any{"version": 2})
	if c != http.StatusOK || out["version"] != float64(2) || !strings.Contains(strings.Join(anyStrings(out["dropped"]), ","), "Tpl Old") {
		t.Fatalf("adopt v2 = %d %v", c, out)
	}
	enabled := map[string]bool{}
	for _, p := range f.exportPolicies(t, "token-a")["policies"].([]any) {
		m := p.(map[string]any)
		enabled[m["name"].(string)] = m["enabled"].(bool)
		if m["name"] == "Tpl USB" && m["stage"] != "simulate" {
			t.Fatalf("override lost on upgrade: %v", m)
		}
	}
	if enabled["Tpl Old"] || !enabled["Tpl New"] {
		t.Fatalf("after v2, enabled = %v", enabled)
	}

	// A template cannot take over a policy the customer wrote itself.
	if rec := f.postJSON(t, "/api/v1/policies/import?mode=apply", "token-a", partnerTemplateDoc("Mine")); rec.Code != http.StatusOK {
		t.Fatalf("own policy = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/templates/"+tid+"/versions", "token-b",
		map[string]any{"document": partnerTemplateDoc("Tpl USB", "Mine")}); rec.Code != http.StatusCreated {
		t.Fatalf("v3 = %d", rec.Code)
	}
	if c, out := adopt("token-a", "plan", map[string]any{"version": 3}); c != http.StatusOK || out["plan"].(map[string]any)["valid"] != false {
		t.Fatalf("takeover plan = %d %v", c, out)
	}

	// Revoking the partner withdraws its templates from the customer.
	if rec := f.do(t, http.MethodDelete, "/api/v1/partner-access/"+f.tenantB.ID.String(), "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/partner-templates", "token-a"); strings.Contains(rec.Body.String(), "Baseline") {
		t.Fatal("a revoked partner's templates are still offered")
	}
}

func anyStrings(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
