package api_test

import (
	"net/http"
	"testing"
)

// TestOIDCConfigNeverReturnsANullDomainsList: a never-configured tenant reads
// its own OIDC config before anyone has ever set one, and the console's own
// SSOCard treats `allowed_domains` as an array unconditionally
// (`data.allowed_domains.join(", ")`). A Go nil slice marshals to JSON
// `null`, not `[]`, and that crashed the whole settings page with an
// uncaught TypeError in a real browser -- found by loading it, not by any
// test, because none existed for this endpoint at all.
func TestOIDCConfigNeverReturnsANullDomainsList(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/auth/oidc/config", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	got := decode(t, rec.Body)
	domains, ok := got["allowed_domains"].([]any)
	if !ok {
		t.Fatalf("allowed_domains = %v (%T), want a JSON array, not null",
			got["allowed_domains"], got["allowed_domains"])
	}
	if len(domains) != 0 {
		t.Errorf("allowed_domains = %v, want empty for a never-configured tenant", domains)
	}
}
