package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Turning a policy off without touching its rule.
//
// Until this endpoint existed the only way to disable a policy was PUT, which
// publishes a new immutable version of the document every time by design. Three
// things followed, and the first is why this is not a tidy-up:
//
// The console's editor can only represent part of the policy model. Loading a
// rule with a destination, subject, device or application clause into the form
// and saving it discarded that clause -- so an administrator whose only intent
// was "switch this off" could publish a rule matching different traffic and be
// told nothing -- usually more of it, because the clauses sit under an `all`
// and dropping one removes a restriction.
//
// Second, two consecutive versions holding byte-identical documents leave an
// investigator comparing them with nothing to see, because the flag that
// changed is not part of the document.
//
// Third, the audit record said "policy.update". Switching a control off at two
// in the morning is a different act from editing one.

// policy creates one and returns its id and first version.
func (f *fixture) policy(t *testing.T, name string, enabled bool) (id string, version float64) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": name, "severity": "high", "eval_order": 10, "enabled": enabled,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	id, _ = body["ID"].(string)
	version, _ = body["CurrentVersion"].(float64)
	if id == "" {
		t.Fatalf("no policy id in %v", body)
	}
	return id, version
}

// enabledNow reads the flag and the current version back off the list.
func (f *fixture) policyState(t *testing.T, id string) (enabled bool, version float64) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	enabled, _ = body["Enabled"].(bool)
	version, _ = body["CurrentVersion"].(float64)
	return enabled, version
}

func (f *fixture) setEnabled(t *testing.T, id string, body any, token string) *http.Response {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/policies/"+id+"/enabled", token, body)
	return rec.Result()
}

// --- The operation ----------------------------------------------------------

func TestAPolicyCanBeDisabledWithoutPublishingANewVersion(t *testing.T) {
	f := newFixture(t)
	id, before := f.policy(t, "Block Aadhaar to removable media", true)

	resp := f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	enabled, after := f.policyState(t, id)
	if enabled {
		t.Error("the policy is still enabled")
	}
	if after != before {
		t.Errorf("version moved from %v to %v. Disabling a rule must not publish a "+
			"new version of it: an incident cites the version that produced it, and "+
			"two versions with identical documents leave an investigator comparing "+
			"them with nothing to see", before, after)
	}
}

func TestADisabledPolicyCanBeEnabledAgain(t *testing.T) {
	f := newFixture(t)
	id, before := f.policy(t, "Block Aadhaar", false)

	if resp := f.setEnabled(t, id, map[string]any{"enabled": true}, "token-a"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	enabled, after := f.policyState(t, id)
	if !enabled {
		t.Error("the policy is still disabled")
	}
	if after != before {
		t.Errorf("version moved from %v to %v", before, after)
	}
}

// The rule text is not touched, which is the whole point.
func TestDisablingLeavesTheRuleExactlyAsItWas(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	rec := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	before, _ := json.Marshal(decode(t, rec.Body)["document"])

	f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a")

	rec = f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	after, _ := json.Marshal(decode(t, rec.Body)["document"])

	if string(before) != string(after) {
		t.Fatalf("the rule changed:\n before %s\n after  %s", before, after)
	}
}

// --- The request ------------------------------------------------------------

// The defaulting bug this guards against would switch a control off because
// somebody sent an empty object.
func TestAnAbsentEnabledFieldIsRefusedRatherThanReadAsFalse(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	resp := f.setEnabled(t, id, map[string]any{}, "token-a")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if enabled, _ := f.policyState(t, id); !enabled {
		t.Fatal("a request with no `enabled` field disabled the policy. An empty " +
			"body must never be read as 'switch enforcement off'")
	}
}

func TestAMalformedPolicyIDIsRefused(t *testing.T) {
	f := newFixture(t)
	resp := f.setEnabled(t, "not-a-uuid", map[string]any{"enabled": false}, "token-a")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestAnUnknownPolicyIsNotFound(t *testing.T) {
	f := newFixture(t)
	resp := f.setEnabled(t, "00000000-0000-0000-0000-000000000000",
		map[string]any{"enabled": false}, "token-a")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

// --- Who may do it ----------------------------------------------------------

// Switching enforcement off is an administrator's act. An analyst who could do
// it could turn the product off and keep the console looking normal.
func TestAnAnalystCannotDisableAPolicy(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	resp := f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a-analyst")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if enabled, _ := f.policyState(t, id); !enabled {
		t.Fatal("an analyst disabled a policy")
	}
}

func TestAnotherTenantCannotDisableThisTenantsPolicy(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	// Row-level security hides the row, so the UPDATE matches nothing.
	resp := f.setEnabled(t, id, map[string]any{"enabled": false}, "token-b")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if enabled, _ := f.policyState(t, id); !enabled {
		t.Fatal("tenant B disabled tenant A's policy")
	}
}

// --- The audit record -------------------------------------------------------

// Two action names rather than one with a field, because "who turned
// enforcement off" is asked of the audit log directly and an action name is
// what somebody can filter on.
func TestDisablingIsAuditedAsItsOwnAction(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)

	f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a")
	f.setEnabled(t, id, map[string]any{"enabled": true}, "token-a")

	// Read straight off the table. The store appends audit entries and verifies
	// the chain; nothing lists them, so there is no method to call here.
	rows, err := f.env.AdminConn(t).Query(context.Background(),
		`select action from audit_log where tenant_id = $1 and target_id = $2`,
		f.tenantA.ID, id)
	if err != nil {
		t.Fatalf("read audit_log: %v", err)
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seen[action] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	for _, want := range []string{"policy.disable", "policy.enable"} {
		if !seen[want] {
			t.Errorf("no %q in the audit log. Switching a control off is a different "+
				"act from editing one, and the people who read these logs are "+
				"looking for exactly that difference", want)
		}
	}
	if seen["policy.update"] {
		t.Error("disabling a policy was recorded as policy.update, which is what it " +
			"used to be and what made it invisible")
	}
}
