package api_test

import (
	"net/http"
	"testing"
)

// The owner can switch tamper protection on and off repeatedly. The second
// switch used to return 500 (a not-null violation in the store's upsert).
func TestTamperProtectionCanBeSwitchedMoreThanOnce(t *testing.T) {
	az := newAuthzFixture(t)
	for i, on := range []bool{true, false, true, false} {
		body := map[string]any{"tamper_protection": on}
		if !on {
			body["reason"] = "rolling out the new agent build to the test lab"
		}
		rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent", "token-a-owner", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("switch %d (to %v) = %d %s, want 200", i+1, on, rec.Code, rec.Body)
		}
		if got := decode(t, rec.Body); got["tamper_protection"] != on {
			t.Fatalf("switch %d: response %v, want tamper_protection=%v", i+1, got, on)
		}
	}
}
