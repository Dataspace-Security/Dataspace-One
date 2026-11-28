package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
)

// Plan entitlements: what Starter does not include is refused with 402 and a
// body naming the feature and the plan that has it. What a workspace already
// set up before a downgrade is left in place and can still be removed.

// onPlan moves tenant A to a plan, with the account cache off so the very
// next request sees it.
func onPlan(t *testing.T, f *fixture, plan string) {
	t.Helper()
	f.server.SetAccountStateCacheTTL(-1)
	if err := f.env.DB.SetTenantPlan(t.Context(), f.tenantA.ID, plan, nil); err != nil {
		t.Fatal(err)
	}
}

func wantPlanRequired(t *testing.T, rec interface {
	Result() *http.Response
}, body, feature, what string) {
	t.Helper()
	if code := rec.Result().StatusCode; code != http.StatusPaymentRequired {
		t.Fatalf("%s = %d, want 402 (body %s)", what, code, body)
	}
	if !strings.Contains(body, `"feature":"`+feature+`"`) || !strings.Contains(body, `"required_plan":"team"`) {
		t.Errorf("%s: the refusal should name %s and Team: %s", what, feature, body)
	}
}

func TestStarterCannotUploadAnEDMDataset(t *testing.T) {
	f := newFixture(t)
	onPlan(t, f, "starter")
	csv, _ := customerCSV(5)
	rec := f.upload(t, "token-a", "customers", 5, csv)
	wantPlanRequired(t, rec, rec.Body.String(), "edm", "upload on Starter")
}

func TestADowngradedWorkspaceKeepsAndCanRemoveItsDatasets(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(5)
	if rec := f.upload(t, "token-a", "customers", 5, csv); rec.Code != http.StatusCreated {
		t.Fatalf("upload on the trial = %d %s", rec.Code, rec.Body)
	}
	onPlan(t, f, "starter")

	if rec := f.do(t, http.MethodGet, "/api/v1/datasets", "token-a"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "customers") {
		t.Fatalf("list after downgrade = %d %s, want the dataset still listed", rec.Code, rec.Body)
	}
	// A new rule on it is refused: the bundle would not carry the index.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", referencing(map[string]any{"dataset": "customers"}))
	wantPlanRequired(t, rec, rec.Body.String(), "edm", "a policy on a dataset, on Starter")

	if rec := f.do(t, http.MethodDelete, "/api/v1/datasets/customers", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete after downgrade = %d %s, want 200: cleaning up is always allowed", rec.Code, rec.Body)
	}
}

// verdict is "warn" for the AI channels (a prompt-capable channel, so the
// rule is well-formed and only the plan gate decides it) and "log" for the
// other channels, where the save-time channel check now refuses a warn that
// nothing could show.
func aiRule(channel, verdict string) map[string]any {
	return map[string]any{
		"name": "rule on " + channel, "severity": "high", "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{channel}},
				map[string]any{"data": map[string]any{"detector": "aadhaar"}},
			}},
			"action": map[string]any{"verdict": verdict},
		},
	}
}

func TestStarterCannotWriteRulesForTheAIPromptChannel(t *testing.T) {
	f := newFixture(t)
	onPlan(t, f, "starter")

	for _, ch := range []string{"ai_prompt", "ai_response"} {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", aiRule(ch, "warn"))
		wantPlanRequired(t, rec, rec.Body.String(), "ai_prompt", "a rule on "+ch+", on Starter")
	}
	// Clipboard is Starter's, and a paste into ChatGPT is still a paste: a
	// rule that does not name the AI channel is untouched.
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", aiRule("clipboard", "log")); rec.Code != http.StatusCreated {
		t.Fatalf("a clipboard rule on Starter = %d %s, want 201", rec.Code, rec.Body)
	}
}

func TestTeamAndTheTrialIncludeEverything(t *testing.T) {
	f := newFixture(t) // the fixture tenant is on a trial of Team
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", aiRule("ai_prompt", "warn")); rec.Code != http.StatusCreated {
		t.Fatalf("an AI rule on the trial = %d %s, want 201", rec.Code, rec.Body)
	}
	onPlan(t, f, "team")
	csv, _ := customerCSV(5)
	if rec := f.upload(t, "token-a", "customers", 5, csv); rec.Code != http.StatusCreated {
		t.Fatalf("upload on Team = %d %s, want 201", rec.Code, rec.Body)
	}
}

// A self-hosted deployment is licensed, not billed: its tenant row says
// "trial" only because that is the column default.
func TestThePrivateEditionIsNeverPlanGated(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.SingleTenant = true })
	onPlan(t, f, "starter")
	csv, _ := customerCSV(5)
	if rec := f.upload(t, "token-a", "customers", 5, csv); rec.Code != http.StatusCreated {
		t.Fatalf("upload on the private edition = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", aiRule("ai_prompt", "warn")); rec.Code != http.StatusCreated {
		t.Fatalf("an AI rule on the private edition = %d %s, want 201", rec.Code, rec.Body)
	}
}

// A rule written on the trial is still enabled after a downgrade. Publishing
// would ship it again; the publish is refused naming it, so the admin turns
// it off or upgrades knowingly rather than finding later that a bundle
// quietly changed what the fleet enforces.
func TestPublishingOnStarterNamesTheRulesTheTrialLeftBehind(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", aiRule("ai_prompt", "warn"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("an AI rule on the trial = %d %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["ID"].(string)
	onPlan(t, f, "starter")

	rec = f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{})
	wantPlanRequired(t, rec, rec.Body.String(), "ai_prompt", "publish on Starter with an AI rule enabled")
	if !strings.Contains(rec.Body.String(), "rule on ai_prompt") {
		t.Errorf("the refusal should name the rule to turn off: %s", rec.Body)
	}

	if rec := f.postJSON(t, "/api/v1/policies/"+id+"/enabled", "token-a", map[string]any{"enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", rec.Code, rec.Body)
	}
	// The only rule is off now, so this publish is empty and says so.
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"allow_empty": true}); rec.Code != http.StatusCreated {
		t.Fatalf("publish with the AI rule off = %d %s, want 201", rec.Code, rec.Body)
	}
	// And it cannot be switched back on while on Starter.
	rec = f.postJSON(t, "/api/v1/policies/"+id+"/enabled", "token-a", map[string]any{"enabled": true})
	wantPlanRequired(t, rec, rec.Body.String(), "ai_prompt", "re-enable an AI rule on Starter")
}

func TestStarterCannotTurnOnASIEMFeed(t *testing.T) {
	f := newFixture(t)
	onPlan(t, f, "starter")
	dest := map[string]any{"name": "soc", "kind": "syslog_tcp", "url": "collector.bank.example:514"}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", dest)
	wantPlanRequired(t, rec, rec.Body.String(), "siem", "an enabled SIEM destination on Starter")
}

func TestADowngradedSIEMFeedCanBeTurnedOffAndRemoved(t *testing.T) {
	f := newFixture(t)
	dest := map[string]any{"name": "soc", "kind": "syslog_tcp", "url": "collector.bank.example:514"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", dest); rec.Code != http.StatusOK {
		t.Fatalf("configure on the trial = %d %s", rec.Code, rec.Body)
	}
	onPlan(t, f, "starter")

	dest["enabled"] = false
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", dest); rec.Code != http.StatusOK {
		t.Fatalf("turn off after downgrade = %d %s, want 200", rec.Code, rec.Body)
	}
	rec := f.postJSON(t, "/api/v1/siem/soc/test", "token-a", map[string]any{})
	wantPlanRequired(t, rec, rec.Body.String(), "siem", "a test event on Starter")
	if rec := f.do(t, http.MethodDelete, "/api/v1/siem/soc", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete after downgrade = %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestStarterCannotTurnOnTicketingOrFileATicket(t *testing.T) {
	f := newFixture(t)
	dest := map[string]any{"name": "jira", "url": "https://tickets.bank.example/webhook"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing", "token-a", dest); rec.Code != http.StatusOK {
		t.Fatalf("configure on the trial = %d %s", rec.Code, rec.Body)
	}
	onPlan(t, f, "starter")

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing", "token-a", dest)
	wantPlanRequired(t, rec, rec.Body.String(), "ticketing", "an enabled ticketing destination on Starter")

	rec = f.postJSON(t, "/api/v1/incidents/"+"01a13584-0000-7000-8000-000000000000"+"/ticket", "token-a", map[string]any{})
	wantPlanRequired(t, rec, rec.Body.String(), "ticketing", "filing a ticket on Starter")

	dest["enabled"] = false
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing", "token-a", dest); rec.Code != http.StatusOK {
		t.Fatalf("turn off after downgrade = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/ticketing/jira", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete after downgrade = %d %s, want 200", rec.Code, rec.Body)
	}
}

// Setting up SSO is refused on Starter before anything else is looked at
// (the body is not even read), and reading the configuration still works so
// a downgraded workspace can see what it has.
func TestStarterCannotSetUpSSO(t *testing.T) {
	f := newFixture(t)
	onPlan(t, f, "starter")
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/auth/oidc/config", "token-a",
		map[string]any{"issuer": "https://login.bank.example", "client_id": "dlp"})
	wantPlanRequired(t, rec, rec.Body.String(), "sso", "SSO setup on Starter")
	if rec := f.do(t, http.MethodGet, "/api/v1/auth/oidc/config", "token-a"); rec.Code == http.StatusPaymentRequired {
		t.Errorf("reading the SSO configuration on Starter = 402; it must stay readable")
	}
}

// The console decides what to offer from the account state every page
// already reads, and the plan cards from the catalogue.
func TestTheAccountAndCatalogueSayWhatThePlanIncludes(t *testing.T) {
	f := newFixture(t)
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a-auditor").Body)
	feats, _ := body["features"].(map[string]any)
	if feats["edm"] != true || feats["sso"] != true || body["retention_cap_days"] != float64(0) {
		t.Errorf("trial of Team: features %v cap %v, want everything and no cap", feats, body["retention_cap_days"])
	}

	onPlan(t, f, "starter")
	body = decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a-auditor").Body)
	feats, _ = body["features"].(map[string]any)
	for _, k := range []string{"ai_prompt", "edm", "siem", "ticketing", "sso"} {
		if feats[k] != false {
			t.Errorf("Starter: features[%s] = %v, want false", k, feats[k])
		}
	}
	if body["retention_cap_days"] != float64(30) {
		t.Errorf("Starter: retention_cap_days = %v, want 30", body["retention_cap_days"])
	}

	plans, _ := decode(t, f.do(t, http.MethodGet, "/api/v1/billing", "token-a").Body)["plans"].([]any)
	for _, raw := range plans {
		p := raw.(map[string]any)
		inc, _ := p["includes"].([]any)
		switch p["key"] {
		case "starter":
			if len(inc) != 0 || p["retention_cap_days"] != float64(30) {
				t.Errorf("starter card: includes %v cap %v", inc, p["retention_cap_days"])
			}
		case "team", "enterprise":
			if len(inc) != 5 {
				t.Errorf("%v card includes %v, want all five features", p["key"], inc)
			}
		}
	}
}
