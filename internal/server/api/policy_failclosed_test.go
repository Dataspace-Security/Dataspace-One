package api_test

import (
	"net/http"
	"testing"
)

// fail_closed is a per-policy opt-in to deny when the endpoint's decision
// budget expires (ADR-0004 control 2). It only means something on a blocking
// verdict, so the API refuses it anywhere else rather than store a setting
// that silently does nothing.

func (f *fixture) failClosedPolicy(t *testing.T, name, verdict string, failClosed bool) *http.Response {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": name, "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"browser_upload"}},
			"action": map[string]any{"verdict": verdict, "fail_closed": failClosed},
		},
	})
	return rec.Result()
}

func TestFailClosedRefusedOnNonBlockingVerdict(t *testing.T) {
	f := newFixture(t)
	for _, v := range []string{"log", "warn", "justify"} {
		resp := f.failClosedPolicy(t, "fc-"+v, v, true)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("verdict %q with fail_closed: status = %d, want 400", v, resp.StatusCode)
		}
	}
}

func TestFailClosedAcceptedOnBlockingVerdict(t *testing.T) {
	f := newFixture(t)
	for _, v := range []string{"block", "quarantine"} {
		resp := f.failClosedPolicy(t, "fc-ok-"+v, v, true)
		if resp.StatusCode != http.StatusCreated {
			t.Errorf("verdict %q with fail_closed: status = %d, want 201", v, resp.StatusCode)
		}
	}
}

func TestFailClosedOffIsAlwaysAccepted(t *testing.T) {
	f := newFixture(t)
	resp := f.failClosedPolicy(t, "fc-off", "warn", false)
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("status = %d, want 201 when fail_closed is not set", resp.StatusCode)
	}
}
