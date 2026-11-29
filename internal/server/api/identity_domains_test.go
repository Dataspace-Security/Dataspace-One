package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// NEW-H2: the NetBIOS -> verified domain mapping is what lets a policy naming
// jdoe@alpha.example match ALPHA\jdoe. It widens who a carve-out waives a
// block for, so it is admin-only, step-up gated, audited with before and
// after, refused for an unverified domain, and carried in the next bundle.
func TestMappingANetBIOSDomainIsAdminOnlyAuditedAndReachesTheBundle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	verified, unverified := uuid.New(), uuid.New()
	dom := uniqueDomain()
	if _, err := f.env.AdminConn(t).Exec(ctx, `
		insert into tenant_domains (id, tenant_id, domain, token, verified_at) values
			($1, $3, $4, 'tok-0123456789abcdef', now()),
			($2, $3, $5, 'tok-fedcba9876543210', null)`, verified, unverified, f.tenantA.ID, dom, uniqueDomain()); err != nil {
		t.Fatal(err)
	}
	path := func(id uuid.UUID) string { return "/api/v1/domains/" + id.String() + "/netbios" }

	for _, tok := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.sendJSON(t, http.MethodPut, path(verified), tok, map[string]any{"netbios_name": "ALPHA"}); rec.Code != http.StatusForbidden {
			t.Errorf("%s mapping = %d, want 403", tok, rec.Code)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, path(unverified), "token-a", map[string]any{"netbios_name": "BETA"}); rec.Code != http.StatusConflict {
		t.Errorf("mapping an unverified domain = %d %s, want 409", rec.Code, rec.Body)
	}
	for _, bad := range []string{"NAME WITH SPACE", `A\B`, "SIXTEEN-CHARS-XX"} {
		if rec := f.sendJSON(t, http.MethodPut, path(verified), "token-a", map[string]any{"netbios_name": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("mapping %q = %d, want 400", bad, rec.Code)
		}
	}
	rec := f.sendJSON(t, http.MethodPut, path(verified), "token-a", map[string]any{"netbios_name": "alpha"})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["netbios_name"] != "ALPHA" {
		t.Fatalf("mapping = %d %s, want 200 with ALPHA", rec.Code, rec.Body)
	}
	if n := f.countAudit(t, "domain.netbios"); n != 1 {
		t.Errorf("domain.netbios audit rows = %d, want 1", n)
	}

	b := f.publishAndRead(t)
	if b.IdentityDomains["alpha"] != dom {
		t.Errorf("bundle identity domains = %v, want alpha -> %s", b.IdentityDomains, dom)
	}
	if !policy.IdentityMatches("jdoe@"+dom, `ALPHA\jdoe`, b.IdentityDomains) {
		t.Error("the published mapping does not tie ALPHA\\jdoe to jdoe@alpha.example")
	}

	// Unmapping takes it out of the next bundle.
	if rec := f.sendJSON(t, http.MethodPut, path(verified), "token-a", map[string]any{"netbios_name": ""}); rec.Code != http.StatusOK {
		t.Fatalf("unmapping = %d %s", rec.Code, rec.Body)
	}
	if b := f.publishAndRead(t); len(b.IdentityDomains) != 0 {
		t.Errorf("bundle identity domains after unmapping = %v", b.IdentityDomains)
	}
}

// Govern/Admin live test (low): an integration's error reached the console
// as "siem: destination url must be ..." -- prefixed and lower-case.
func TestIntegrationErrorsReadAsSentences(t *testing.T) {
	f := newFixture(t)
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", map[string]any{"name": "soc", "kind": "splunk_hec", "url": "ftp://x"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad SIEM save = %d %s, want 400", rec.Code, rec.Body)
	}
	msg, _ := decode(t, rec.Body)["error"].(string)
	// No package prefix; the leading kind is an identifier, so it keeps its
	// case rather than reading "Splunk_hec" (D9).
	if msg != "splunk_hec url must be https" || strings.HasPrefix(msg, "siem:") {
		t.Errorf("SIEM error = %q, want it without the package prefix, the identifier's case kept", msg)
	}
}
