package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
)

// Device-control rules through the API: stored as policies compiled from
// their rule, listed and ordered on their own, isolated per tenant, audited,
// and compiled into the bundle with first-match precedence and device groups
// expanded.

func (f *fixture) createDeviceRule(t *testing.T, token, name string, rule map[string]any) (int, map[string]any) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/policies", token, map[string]any{
		"name": name, "severity": "medium", "enabled": true,
		"document": map[string]any{
			// A hand-written match beside the rule: the server must ignore it
			// and compile the rule, or the two could disagree.
			"match":          map[string]any{"channel": []string{"print"}},
			"action":         map[string]any{"verdict": "log"},
			"device_control": rule,
		},
	})
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

type listedRule struct {
	PolicyID  string            `json:"policy_id"`
	Name      string            `json:"name"`
	Stage     string            `json:"stage"`
	EvalOrder int               `json:"eval_order"`
	Rule      policy.DeviceRule `json:"rule"`
}

func (f *fixture) deviceRules(t *testing.T, token string) []listedRule {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/device-control/rules", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list device rules = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Rules []listedRule `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Rules
}

func TestADeviceRuleIsStoredCompiledFromItsRule(t *testing.T) {
	f := newFixture(t)
	code, created := f.createDeviceRule(t, "token-a", "USB read-only", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "read_only",
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, created)
	}
	id, _ := created["ID"].(string)

	rec := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}
	var detail struct {
		Document policy.PolicyDocument `json:"document"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Document.Action.Verdict != policy.Block || !detail.Document.Action.NotifyUser {
		t.Errorf("action = %+v, want a block that tells the person", detail.Document.Action)
	}
	raw, _ := json.Marshal(detail.Document.Match)
	if !strings.Contains(string(raw), `"usb"`) || strings.Contains(string(raw), `"print"`) ||
		!strings.Contains(string(raw), `"file_copy"`) {
		t.Errorf("stored match is not the compiled rule: %s", raw)
	}

	rules := f.deviceRules(t, "token-a")
	if len(rules) != 1 || rules[0].PolicyID != id || rules[0].Rule.Action != policy.DeviceReadOnly {
		t.Fatalf("list = %+v", rules)
	}
	// An ordinary policy is not a device rule.
	f.policyWith(t, "ordinary", "block")
	if n := len(f.deviceRules(t, "token-a")); n != 1 {
		t.Errorf("list has %d rules after an ordinary policy was added, want 1", n)
	}
	// Readable by an analyst, like the policies themselves.
	if n := len(f.deviceRules(t, "token-a-analyst")); n != 1 {
		t.Errorf("analyst sees %d rules, want 1", n)
	}
}

func TestADeviceRuleTheAgentCannotSeeIsRefused(t *testing.T) {
	f := newFixture(t)
	for name, rule := range map[string]map[string]any{
		"phone":       {"match": map[string]any{"kind": "class", "class": "phone"}, "action": "block"},
		"bad vid":     {"match": map[string]any{"kind": "vid_pid", "vid": "SanDisk"}, "action": "block"},
		"port serial": {"match": map[string]any{"kind": "serial", "serial": "6&2C5B1E&0"}, "action": "allow"},
		"no action":   {"match": map[string]any{"kind": "any_removable"}},
	} {
		if code, body := f.createDeviceRule(t, "token-a", name, rule); code != http.StatusBadRequest {
			t.Errorf("%s: create = %d %v, want 400", name, code, body)
		}
	}
}

func TestDeviceRulesNeedPolicyPublish(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if code, _ := f.createDeviceRule(t, token, "x", map[string]any{
			"match": map[string]any{"kind": "any_removable"}, "action": "block",
		}); code != http.StatusForbidden {
			t.Errorf("%s create = %d, want 403", token, code)
		}
	}
	_, created := f.createDeviceRule(t, "token-a", "block", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	id := created["ID"].(string)
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", token, map[string]any{"policy_ids": []string{id}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s reorder = %d, want 403", token, rec.Code)
		}
	}
	if n := f.countAudit(t, "device_control.reorder"); n != 0 {
		t.Errorf("a refused reorder was audited %d times", n)
	}
}

func TestReorderingDeviceRulesIsAuditedAndScopedToDeviceRules(t *testing.T) {
	f := newFixture(t)
	_, a := f.createDeviceRule(t, "token-a", "block all", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	_, b := f.createDeviceRule(t, "token-a", "allow issued", map[string]any{
		"match": map[string]any{"kind": "serial", "serial": "ISSUED-01"}, "action": "allow",
	})
	blockID, allowID := a["ID"].(string), b["ID"].(string)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-a",
		map[string]any{"policy_ids": []string{allowID, blockID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("reorder = %d %s", rec.Code, rec.Body)
	}
	rules := f.deviceRules(t, "token-a")
	if len(rules) != 2 || rules[0].PolicyID != allowID || rules[1].PolicyID != blockID ||
		rules[0].EvalOrder >= rules[1].EvalOrder {
		t.Fatalf("order after reorder = %+v", rules)
	}
	if n := f.countAudit(t, "device_control.reorder"); n != 1 {
		t.Errorf("reorder audited %d times, want 1", n)
	}
	// Reordering writes no new version: the rule text did not change.
	for _, r := range rules {
		rec := f.do(t, http.MethodGet, "/api/v1/policies/"+r.PolicyID+"/versions", "token-a")
		var v struct {
			Versions []any `json:"versions"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		if len(v.Versions) != 1 {
			t.Errorf("%s has %d versions after a reorder, want 1", r.Name, len(v.Versions))
		}
	}

	// An ordinary policy cannot be slipped into the device-rule order.
	ordinary := f.policyWith(t, "ordinary", "block")
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-a",
		map[string]any{"policy_ids": []string{ordinary, allowID}})
	if rec.Code != http.StatusNotFound {
		t.Errorf("reorder with an ordinary policy = %d, want 404", rec.Code)
	}
	for _, bad := range []map[string]any{
		{"policy_ids": []string{}},
		{"policy_ids": []string{"not-a-uuid"}},
		{"policy_ids": []string{allowID, allowID}},
	} {
		if rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("reorder %v = %d, want 400", bad, rec.Code)
		}
	}
}

func TestDeviceRulesAreTenantIsolated(t *testing.T) {
	f := newFixture(t)
	_, a := f.createDeviceRule(t, "token-a", "block all", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	idA := a["ID"].(string)

	if n := len(f.deviceRules(t, "token-b")); n != 0 {
		t.Errorf("tenant B lists %d of tenant A's device rules", n)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-b",
		map[string]any{"policy_ids": []string{idA}})
	if rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reordering tenant A's rule = %d, want 404", rec.Code)
	}

	// A rule scoped to another tenant's device group is refused: the group
	// is invisible here, so the rule would apply to no device.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-b", map[string]any{"name": "beta branch"})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create group B = %d %s", rec.Code, rec.Body)
	}
	groupB := decode(t, rec.Body)["ID"].(string)
	if code, body := f.createDeviceRule(t, "token-a", "scoped", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block", "device_group": groupB,
	}); code != http.StatusBadRequest {
		t.Errorf("rule on another tenant's group = %d %v, want 400", code, body)
	}
}

// The bundle a publish signs carries the rules with first-match precedence
// and the device group expanded to its members, so the endpoint's ordinary
// evaluator answers as the console's list reads.
func TestPublishedBundleAppliesDeviceRuleOrderAndGroups(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", map[string]any{"name": "finance"})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body)
	}
	group := decode(t, rec.Body)["ID"].(string)
	member := f.deviceOf(t, f.tenantA)
	if _, err := f.env.AdminConn(t).Exec(ctx, `update devices set device_group_id = $1 where id = $2`,
		group, member.ID); err != nil {
		t.Fatal(err)
	}

	_, blk := f.createDeviceRule(t, "token-a", "block all", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	code, allow := f.createDeviceRule(t, "token-a", "finance issued stick", map[string]any{
		"match": map[string]any{"kind": "serial", "serial": "ISSUED-01"}, "action": "allow", "device_group": group,
	})
	if code != http.StatusCreated {
		t.Fatalf("create scoped allow = %d %v", code, allow)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-a",
		map[string]any{"policy_ids": []string{allow["ID"].(string), blk["ID"].(string)}})
	if rec.Code != http.StatusOK {
		t.Fatalf("reorder = %d %s", rec.Code, rec.Body)
	}

	f.publish(t, map[string]any{"allow_empty": true}) // device rules only, no policy
	stored, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := bundle.DecodePolicies(stored)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(compiled)
	if strings.Contains(string(raw), group) && !strings.Contains(string(raw), member.ID.String()) {
		t.Fatalf("the device group reached the bundle unexpanded: %s", raw)
	}
	b := &policy.Bundle{Version: 1, Policies: compiled, DefaultVerdict: policy.Log}

	write := func(device, serial string) policy.Decision {
		return policy.Evaluate(b, policy.Input{
			At: time.Now(), Channel: policy.USB, Operation: "file_copy", DeviceID: device,
			Destination: policy.Destination{Kind: "removable", Serial: serial},
		})
	}
	if d := write(member.ID.String(), "ISSUED-01"); d.Verdict != policy.Allow {
		t.Errorf("finance laptop, issued stick: %q from %q, want allow", d.Verdict, d.PolicyID)
	}
	if d := write("00000000-0000-4000-8000-000000000099", "ISSUED-01"); d.Verdict != policy.Block {
		t.Errorf("another laptop, issued stick: %q, want block", d.Verdict)
	}
	if d := write(member.ID.String(), "SOMEONE-ELSES"); d.Verdict != policy.Block {
		t.Errorf("finance laptop, unknown stick: %q, want block", d.Verdict)
	}

}

func TestPoliciesAsCodeRoundTripsADeviceRule(t *testing.T) {
	f := newFixture(t)
	if code, body := f.createDeviceRule(t, "token-a", "encrypted only", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "encrypted_only",
	}); code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, body)
	}
	doc := f.exportPolicies(t, "token-a")
	status, plan := f.importPolicies(t, "plan", doc)
	if status != http.StatusOK {
		t.Fatalf("plan = %d %v", status, plan)
	}
	summary, _ := plan["summary"].(map[string]any)
	if summary["update"] != nil || summary["create"] != nil {
		t.Errorf("re-importing the export changes something: %v", plan)
	}
}

// An Allow with an end date goes through the API, is listed with it, and
// reaches the published bundle as something the endpoint stops applying
// at that moment by itself: before it the stick is allowed, from it the
// block below takes the stick back -- with no publish in between.
func TestAnExpiringAllowStopsApplyingInThePublishedBundle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)

	_, blk := f.createDeviceRule(t, "token-a", "block all", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	code, allow := f.createDeviceRule(t, "token-a", "visitor stick for a day", map[string]any{
		"match": map[string]any{"kind": "serial", "serial": "VISITOR-01"}, "action": "allow",
		"expires_at": expires.Format(time.RFC3339),
	})
	if code != http.StatusCreated {
		t.Fatalf("create expiring allow = %d %v", code, allow)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-control/order", "token-a",
		map[string]any{"policy_ids": []string{allow["ID"].(string), blk["ID"].(string)}})
	if rec.Code != http.StatusOK {
		t.Fatalf("reorder = %d %s", rec.Code, rec.Body)
	}
	var listed *listedRule
	for _, r := range f.deviceRules(t, "token-a") {
		if r.PolicyID == allow["ID"].(string) {
			listed = &r
		}
	}
	if listed == nil || listed.Rule.ExpiresAt == nil || !listed.Rule.ExpiresAt.Equal(expires) {
		t.Fatalf("listed rule does not carry its expiry %s: %+v", expires, listed)
	}

	f.publish(t, map[string]any{"allow_empty": true}) // device rules only, no policy
	stored, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := bundle.DecodePolicies(stored)
	if err != nil {
		t.Fatal(err)
	}
	b := &policy.Bundle{Version: 1, Policies: compiled, DefaultVerdict: policy.Log}
	write := func(at time.Time) policy.Decision {
		return policy.Evaluate(b, policy.Input{
			At: at, Channel: policy.USB, Operation: "file_copy", DeviceID: "dev-1",
			Destination: policy.Destination{Kind: "removable", Serial: "VISITOR-01"},
		})
	}
	if d := write(expires.Add(-time.Minute)); d.Verdict != policy.Allow {
		t.Errorf("a minute before expiry: %q from %q, want allow", d.Verdict, d.PolicyID)
	}
	if d := write(expires); d.Verdict != policy.Block || d.PolicyID != blk["ID"].(string) {
		t.Errorf("at expiry: %q from %q, want block from the block-all rule", d.Verdict, d.PolicyID)
	}
	if d := write(expires.Add(48 * time.Hour)); d.Verdict != policy.Block {
		t.Errorf("two days after expiry: %q, want block", d.Verdict)
	}
}

// Only an allow can carry an expiry, on every path that writes one: an
// agent too old to read it would never apply a block or read-only rule that
// carries one. Create and update answer 400, an import's plan names the
// rule, and a hand-written match that leans on "before" the unsafe way is
// refused the same.
func TestOnlyAnAllowDeviceRuleCanExpireThroughTheAPI(t *testing.T) {
	f := newFixture(t)
	expires := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	rule := func(action string) map[string]any {
		return map[string]any{
			"match": map[string]any{"kind": "any_removable"}, "action": action, "expires_at": expires,
		}
	}

	for _, action := range []string{"block", "read_only", "encrypted_only"} {
		code, body := f.createDeviceRule(t, "token-a", "until friday "+action, rule(action))
		if code != http.StatusBadRequest {
			t.Errorf("create %s with an expiry = %d %v, want 400", action, code, body)
			continue
		}
		if msg, _ := body["error"].(string); !strings.Contains(msg, "only an allow rule can expire") {
			t.Errorf("create %s with an expiry: %q, want it to say only an allow can expire", action, msg)
		}
	}
	if code, body := f.createDeviceRule(t, "token-a", "visitor stick", rule("allow")); code != http.StatusCreated {
		t.Fatalf("create allow with an expiry = %d %v, want 201", code, body)
	}

	// An existing block cannot gain one on edit either.
	code, blk := f.createDeviceRule(t, "token-a", "block usb", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	if code != http.StatusCreated {
		t.Fatalf("create block = %d %v", code, blk)
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/policies/"+blk["ID"].(string), "token-a", map[string]any{
		"name": "block usb", "severity": "medium", "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"channel": []string{"usb"}}, "action": map[string]any{"verdict": "block"},
			"device_control": rule("block"),
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("update block to expire = %d %s, want 400", rec.Code, rec.Body)
	}

	// Policies as code: the plan is invalid and says why; apply refuses.
	doc := f.exportPolicies(t, "token-a")
	doc["policies"] = append(doc["policies"].([]any), map[string]any{
		"name": "imported read-only until friday", "severity": "medium", "eval_order": 50, "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"channel": []string{"usb"}}, "action": map[string]any{"verdict": "block"},
			"device_control": rule("read_only"),
		},
	})
	status, plan := f.importPolicies(t, "plan", doc)
	if status != http.StatusOK || plan["valid"] != false {
		t.Fatalf("plan = %d %v, want an invalid plan", status, plan)
	}
	var named bool
	for _, c := range plan["changes"].([]any) {
		c := c.(map[string]any)
		if c["name"] == "imported read-only until friday" {
			msg, _ := c["error"].(string)
			named = strings.Contains(msg, "only an allow rule can expire")
		}
	}
	if !named {
		t.Errorf("the plan does not say why the imported rule is refused: %v", plan)
	}
	doc["base"] = plan["base"]
	if status, body := f.importPolicies(t, "apply", doc); status != http.StatusUnprocessableEntity {
		t.Errorf("apply = %d %v, want 422", status, body)
	}

	// A hand-written match: "block while before X" and "allow unless before
	// X" both fail open on an older agent; "allow while before X" does not.
	raw := func(name, verdict string, match map[string]any) int {
		return f.sendJSON(t, http.MethodPost, "/api/v1/policies", "token-a", map[string]any{
			"name": name, "severity": "medium", "enabled": true,
			"document": map[string]any{"match": match, "action": map[string]any{"verdict": verdict}},
		}).Code
	}
	usbBefore := map[string]any{"all": []any{
		map[string]any{"channel": []string{"usb"}}, map[string]any{"before": expires},
	}}
	usbNotBefore := map[string]any{"all": []any{
		map[string]any{"channel": []string{"usb"}}, map[string]any{"not": map[string]any{"before": expires}},
	}}
	if c := raw("raw block before", "block", usbBefore); c != http.StatusBadRequest {
		t.Errorf("block with before = %d, want 400", c)
	}
	if c := raw("raw allow not before", "allow", usbNotBefore); c != http.StatusBadRequest {
		t.Errorf("allow with not before = %d, want 400", c)
	}
	if c := raw("raw allow before", "allow", usbBefore); c != http.StatusCreated {
		t.Errorf("allow with before = %d, want 201", c)
	}
	if c := raw("raw block not before", "block", usbNotBefore); c != http.StatusCreated {
		t.Errorf("block with not before = %d, want 201", c)
	}
}
