package api_test

import (
	"net/http"
	"testing"
)

// The operation selector is fully fed -- every real observation already
// reports collector.Op* on the way into the decision loop -- unlike the
// selectors policy_selectors_test.go proves are refused. So an
// operation-only condition, unlike those, must be accepted, and a policy
// naming it must actually publish and fire.

func TestAnOperationOnlyConditionIsAccepted(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a",
		policyWith(map[string]any{"operation": []string{"read"}}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

func TestAChannelAndOperationConditionTogetherIsAccepted(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{
		"all": []map[string]any{
			{"channel": []string{"usb"}},
			{"operation": []string{"file_copy", "create", "modify"}},
		},
	}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}
