package api_test

import (
	"net/http"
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

	rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"device_group_id": groupID})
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
