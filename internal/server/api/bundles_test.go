package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// Publishing a bundle changes what every agent in scope evaluates. It has to
// land on the hash-chained audit log like the policy edits that feed it, or the
// log can say a rule was written but never who shipped it to the fleet.

func TestPublishingABundleIsAudited(t *testing.T) {
	f := newFixture(t)
	if rec := f.postJSON(t, "/api/v1/policies", "token-a",
		policyWith(map[string]any{"channel": []string{"usb"}})); rec.Code != http.StatusCreated {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}

	before := f.countAudit(t, "bundle.publish")
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "bundle.publish") - before; got != 1 {
		t.Fatalf("publish wrote %d audit entries, want 1", got)
	}

	published := decode(t, rec.Body)
	detail := f.lastAuditDetail(t, "bundle.publish")
	if detail["version"] != published["version"] {
		t.Errorf("audit version = %v, the response said %v", detail["version"], published["version"])
	}
	if detail["policy_count"] != float64(1) {
		t.Errorf("audit policy_count = %v, want 1", detail["policy_count"])
	}
	if detail["scope"] != "tenant" {
		t.Errorf("audit scope = %v, want tenant", detail["scope"])
	}
	if _, ok := detail["device_group_id"]; ok {
		t.Errorf("a tenant-wide publish should name no group: %v", detail)
	}
}

func TestAGroupScopedPublishNamesTheGroupInTheAudit(t *testing.T) {
	f := newFixture(t)
	group := createGroup(t, f, "token-a", "branch-laptops")
	groupID, _ := group["ID"].(string)

	// No policy here: the scope is what is under test.
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"device_group_id": groupID, "allow_empty": true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	detail := f.lastAuditDetail(t, "bundle.publish")
	if detail["scope"] != "device_group" || detail["device_group_id"] != groupID {
		t.Errorf("audit detail = %v, want scope device_group and group %s", detail, groupID)
	}
}

func TestARefusedPublishWritesNoPublishEntry(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a-auditor", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("auditor publish = %d %s, want 403", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "bundle.publish"); got != 0 {
		t.Errorf("a refused publish wrote %d bundle.publish entries", got)
	}
}

// A publish carrying no enabled policies stops every device in scope
// enforcing and detecting by policy. It is refused unless the request says
// allow_empty, which the console sends only after the admin ticks that they
// understand -- and then it goes through like any other publish.
func TestAnEmptyPublishNeedsAllowEmpty(t *testing.T) {
	f := newFixture(t)

	for _, body := range []map[string]any{
		{},
		{"allow_empty": false},
		// Refused before any approval is requested, not left for a second
		// person to catch.
		{"speed": "emergency", "note": "take everything off the fleet now"},
	} {
		rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("empty publish %v = %d %s, want 400", body, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "0 enabled policies") {
			t.Errorf("the refusal should say why: %s", rec.Body)
		}
	}
	if got := f.countAudit(t, "bundle.publish"); got != 0 {
		t.Errorf("a refused empty publish wrote %d bundle.publish entries", got)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/bundles", "token-a").Body)
	if bundles, _ := list["bundles"].([]any); len(bundles) != 0 {
		t.Errorf("a refused empty publish stored a bundle: %v", bundles)
	}

	// A disabled policy compiles to nothing, so it does not make a publish
	// non-empty.
	f.policy(t, "Off for now", false)
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("a publish of only disabled policies = %d %s, want 400", rec.Code, rec.Body)
	}

	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a",
		map[string]any{"allow_empty": true, "note": "clear the scope"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("empty publish with allow_empty = %d %s, want 201", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["policy_count"]; got != float64(0) {
		t.Errorf("policy_count = %v, want 0", got)
	}
	if got := f.countAudit(t, "bundle.publish"); got != 1 {
		t.Errorf("an allowed empty publish wrote %d bundle.publish entries, want 1", got)
	}

	// With an enabled policy the flag is not needed.
	f.policy(t, "Block USB", true)
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{}); rec.Code != http.StatusCreated {
		t.Errorf("a publish with an enabled policy needs no allow_empty: %d %s", rec.Code, rec.Body)
	}
}
