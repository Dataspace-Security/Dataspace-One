package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// heldFacts reads a held change's facts as the approvers' queue serves them.
func heldFacts(t *testing.T, f *fixture, id string) (map[string]string, string) {
	t.Helper()
	rec := f.do(t, http.MethodGet, changeBackend+"?status=pending", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("queue = %d %s", rec.Code, rec.Body)
	}
	for _, a := range decode(t, rec.Body)["approvals"].([]any) {
		row := a.(map[string]any)
		if row["id"] != id {
			continue
		}
		params := row["params"].(map[string]any)
		out := map[string]string{}
		var all []string
		facts, _ := params["facts"].([]any)
		for _, x := range facts {
			m := x.(map[string]any)
			out[m["label"].(string)] = m["value"].(string)
			all = append(all, m["label"].(string)+"="+m["value"].(string))
		}
		return out, strings.Join(all, "\n")
	}
	t.Fatalf("request %s not in the queue", id)
	return nil, ""
}

// NEW-M3 (final review 2): an approver saw only "save SIEM destination" or
// "change the options of ticketing destination X" and approved blind. The
// queue now says what the change does from the request's safe fields --
// never a secret, a URL's path or query, or the sealed body.
func TestAHeldIntegrationChangeSaysWhatItDoesWithoutItsSecrets(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	u, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantA.ID, Email: "owner-m3@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{UserID: u.ID, TenantID: f.tenantA.ID, Email: u.Email, Role: "owner"}
	if _, err := f.env.DB.PutTicketingDestination(t.Context(), store.TicketingDestination{
		TenantID: f.tenantA.ID, Name: "jira-prod", URL: "https://tickets.example/hook", Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	setChangeMode(t, f, store.ChangeActionIntegrationChange, store.ChangeModeTwoPerson)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", map[string]any{
		"name": "splunk", "kind": "splunk_hec", "secret": "hec-s3cret-value",
		"url": "https://ops:pa55word@splunk.attacker.example:8088/services/collector?token=leaky",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held SIEM save = %d %s", rec.Code, rec.Body)
	}
	facts, all := heldFacts(t, f, approvalID(t, rec, rec.Body.Bytes()))
	if facts["Sends events to"] != "splunk.attacker.example:8088" || facts["Destination"] != "splunk" || facts["Kind"] != "splunk_hec" {
		t.Errorf("SIEM facts = %v", facts)
	}
	for _, secret := range []string{"hec-s3cret-value", "pa55word", "ops:", "leaky", "services/collector"} {
		if strings.Contains(all, secret) {
			t.Errorf("a fact carries %q:\n%s", secret, all)
		}
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/ticketing/jira-prod/options", "token-a-owner", map[string]any{"include_real_name": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held options = %d %s", rec.Code, rec.Body)
	}
	optID := approvalID(t, rec, rec.Body.Bytes())
	facts, _ = heldFacts(t, f, optID)
	// Govern N4: the summary names the option, too.
	if a, err := f.env.DB.GetChangeApproval(t.Context(), f.tenantA.ID, uuid.MustParse(optID)); err != nil ||
		!strings.Contains(string(a.Params), "turn ON real names on tickets for jira-prod") {
		t.Errorf("options summary = %s (%v)", a.Params, err)
	}
	if got := facts["Real names on tickets"]; !strings.HasPrefix(got, "turns ON") || !strings.Contains(got, "jira-prod") {
		t.Errorf("real-names fact = %q, want it to say real names turn on for jira-prod", got)
	}
}

// A held Owner/Admin grant names the person and the role.
func TestAHeldRoleGrantNamesThePersonAndTheRole(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["approver"].String(), "token-a", map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("role change = %d %s", rec.Code, rec.Body)
	}
	facts, _ := heldFacts(t, f, approvalID(t, rec, rec.Body.Bytes()))
	if facts["Person"] != "approver@alpha.example" || facts["Role granted"] != "Admin" || facts["Role now"] != "Analyst" {
		t.Errorf("role grant facts = %v", facts)
	}
}
