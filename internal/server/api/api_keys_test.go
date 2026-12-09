package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
)

// createAPIKey mints a key as the tenant-A admin and returns its plaintext
// and its row id. Every test in this file starts here.
func (f *fixture) createAPIKey(t *testing.T, as, name string, scopes []string, days int) (token, id string) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/api-keys", as, map[string]any{
		"name": name, "scopes": scopes, "expires_in_days": days,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create api key: status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	token, _ = body["token"].(string)
	key, _ := body["key"].(map[string]any)
	id, _ = key["id"].(string)
	if token == "" || id == "" {
		t.Fatalf("create api key: incomplete response %s", rec.Body)
	}
	return token, id
}

func TestCreateAPIKeyReturnsThePlaintextOnceAndAudits(t *testing.T) {
	f := newFixture(t)

	token, id := f.createAPIKey(t, "token-a", "splunk-pull", []string{"events:read", "events:read"}, 90)
	if !strings.HasPrefix(token, pki.ServiceAccountTokenPrefix) {
		t.Errorf("token %q lacks the service-account prefix", token)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/api-keys", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: status = %d, body %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, token) {
		t.Fatal("the list re-returned a plaintext key")
	}
	listed := decode(t, strings.NewReader(raw))
	keys, _ := listed["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("listed %d keys, want 1", len(keys))
	}
	row := keys[0].(map[string]any)
	if row["id"] != id || row["name"] != "splunk-pull" {
		t.Errorf("row = %v", row)
	}
	// The stored prefix is the first eight characters after dsdlp_sat_, so
	// an operator can match the row against the credential in a script.
	body := strings.TrimPrefix(token, pki.ServiceAccountTokenPrefix)
	if row["prefix"] != body[:8] {
		t.Errorf("prefix = %v, want %q", row["prefix"], body[:8])
	}
	if scopes, _ := row["scopes"].([]any); len(scopes) != 1 || scopes[0] != "events:read" {
		t.Errorf("scopes = %v, want the deduplicated [events:read]", row["scopes"])
	}
	if row["expires_at"] == nil || row["revoked_at"] != nil || row["usable"] != true {
		t.Errorf("row state = expires %v revoked %v usable %v", row["expires_at"], row["revoked_at"], row["usable"])
	}
	if row["role"] != "analyst" {
		t.Errorf("role = %v, want analyst for read-only scopes", row["role"])
	}
	if vocab, _ := listed["scopes"].([]any); len(vocab) != 10 {
		t.Errorf("scope vocabulary = %v, want ten entries (six API, scim, patch:intake, siem:inbound, stream:read)", listed["scopes"])
	}

	if n := f.countAudit(t, "api_key.create"); n != 1 {
		t.Errorf("api_key.create audit rows = %d, want 1", n)
	}
	detail := f.lastAuditDetail(t, "api_key.create")
	if got, _ := detail["scopes"].([]any); len(got) != 1 || got[0] != "events:read" {
		t.Errorf("audit detail scopes = %v", detail["scopes"])
	}
	if tok, _ := detail["token"].(string); strings.Contains(tok, body) {
		t.Errorf("audit detail carries the plaintext: %q", tok)
	}
}

func TestCreateAPIKeyValidatesItsInput(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"no name", map[string]any{"scopes": []string{"events:read"}, "expires_in_days": 30}, http.StatusBadRequest},
		{"no scopes", map[string]any{"name": "x", "scopes": []string{}, "expires_in_days": 30}, http.StatusBadRequest},
		{"unknown scope", map[string]any{"name": "x", "scopes": []string{"events:write"}, "expires_in_days": 30}, http.StatusBadRequest},
		{"too long", map[string]any{"name": "x", "scopes": []string{"events:read"}, "expires_in_days": 401}, http.StatusBadRequest},
		{"negative", map[string]any{"name": "x", "scopes": []string{"events:read"}, "expires_in_days": -1}, http.StatusBadRequest},
		// Never-expiring is an owner's call; the admin fixture is refused.
		{"never as admin", map[string]any{"name": "x", "scopes": []string{"events:read"}, "expires_in_days": 0}, http.StatusForbidden},
	}
	for _, c := range cases {
		rec := f.postJSON(t, "/api/v1/api-keys", "token-a", c.body)
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body %s)", c.name, rec.Code, c.want, rec.Body)
		}
	}
	if n := f.countAudit(t, "api_key.create"); n != 0 {
		t.Errorf("refused creations wrote %d audit rows", n)
	}
}

func TestAnOwnerCanMintAKeyThatNeverExpires(t *testing.T) {
	f := newFixture(t)
	// The never-expiring key is the owner's: an owner-role service account is
	// minted by the owner signing in as a person, and the key is minted by
	// that owner credential.
	ownerU := f.owner(t)
	ownerCookie := f.sessionFor(t, ownerU)
	ownerSA := map[string]any{"email": "owner-bot@alpha.example", "display_name": "CI bot", "role": "owner"}

	// The admin fixture is refused the owner-role account: it is the owner's
	// power with no second factor and no audit identity of its own.
	rec := f.postJSON(t, "/api/v1/service-accounts", "token-a", ownerSA)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin minting an owner-role service account = %d, want 403 (body %s)", rec.Code, rec.Body)
	}
	if f.countAudit(t, "authz.denied") != 1 {
		t.Error("the refusal was not audited")
	}

	// The same mint from the owner's session works.
	rec = f.idReq(t, http.MethodPost, "/api/v1/service-accounts", ownerCookie, ownerSA, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner minting an owner-role service account = %d (body %s)", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)
	rec = f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+id+"/tokens", ownerCookie, map[string]any{"label": "ci"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner minting the first token = %d (body %s)", rec.Code, rec.Body)
	}
	owner, _ := decode(t, rec.Body)["token"].(string)

	rec = f.postJSON(t, "/api/v1/api-keys", owner, map[string]any{
		"name": "board-report", "scopes": []string{"incidents:read", "devices:read"}, "expires_in_days": 0,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	key := body["key"].(map[string]any)
	if key["expires_at"] != nil {
		t.Errorf("expires_at = %v, want null", key["expires_at"])
	}
	// And it authenticates: the lookup treats a null expiry as never.
	token := body["token"].(string)
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents", token); rec.Code != http.StatusOK {
		t.Errorf("never-expiring key refused: status = %d, body %s", rec.Code, rec.Body)
	}
}

func TestAPIKeysRequireAnAdmin(t *testing.T) {
	f := newFixture(t)
	for _, as := range []string{"token-a-analyst", "token-a-auditor"} {
		rec := f.postJSON(t, "/api/v1/api-keys", as, map[string]any{
			"name": "x", "scopes": []string{"events:read"}, "expires_in_days": 30,
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s create: status = %d, want 403", as, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, "/api/v1/api-keys", as); rec.Code != http.StatusForbidden {
			t.Errorf("%s list: status = %d, want 403", as, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, "/api/v1/api-keys/limits", as); rec.Code != http.StatusForbidden {
			t.Errorf("%s limits: status = %d, want 403", as, rec.Code)
		}
	}
	for _, path := range []string{"/api/v1/api-keys", "/api/v1/api-keys/limits"} {
		if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s: status = %d, want 401", path, rec.Code)
		}
	}
}

func TestRevokeAPIKeyStopsItAtOnce(t *testing.T) {
	f := newFixture(t)
	token, id := f.createAPIKey(t, "token-a", "old-laptop-script", []string{"events:read"}, 30)

	if rec := f.do(t, http.MethodGet, "/api/v1/events", token); rec.Code != http.StatusOK {
		t.Fatalf("key did not work before revocation: status = %d, body %s", rec.Code, rec.Body)
	}

	// Tenant B cannot see it, let alone revoke it.
	if rec := f.do(t, http.MethodDelete, "/api/v1/api-keys/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke: status = %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/api-keys", "token-b"); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), id) {
		t.Errorf("tenant B list: status = %d, body %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/api-keys/"+id, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst revoke: status = %d, want 403", rec.Code)
	}

	rec := f.do(t, http.MethodDelete, "/api/v1/api-keys/"+id, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: status = %d, body %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/events", token); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoked key still works: status = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/api-keys/"+id, "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("second revoke: status = %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/api-keys/"+uuid.NewString(), "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown id: status = %d, want 404", rec.Code)
	}

	if n := f.countAudit(t, "api_key.revoke"); n != 1 {
		t.Errorf("api_key.revoke audit rows = %d, want 1", n)
	}
	if detail := f.lastAuditDetail(t, "api_key.revoke"); detail["name"] != "old-laptop-script" {
		t.Errorf("audit detail = %v", detail)
	}

	// The row stays listed, marked revoked, so the operator can see what
	// was turned off and when.
	rec = f.do(t, http.MethodGet, "/api/v1/api-keys", "token-a")
	keys := decode(t, rec.Body)["keys"].([]any)
	row := keys[0].(map[string]any)
	if row["revoked_at"] == nil || row["usable"] != false {
		t.Errorf("revoked row = %v", row)
	}
}

// TestAScopedKeyIsConfinedToItsScopes is the end-to-end statement of what
// scopes are for: the same key, every surface, exactly the ones it names.
func TestAScopedKeyIsConfinedToItsScopes(t *testing.T) {
	f := newFixture(t)
	events, _ := f.createAPIKey(t, "token-a", "splunk-pull", []string{"events:read"}, 90)
	incidentID := uuid.NewString()

	if rec := f.do(t, http.MethodGet, "/api/v1/events", events); rec.Code != http.StatusOK {
		t.Errorf("events:read on GET /api/v1/events: status = %d, body %s", rec.Code, rec.Body)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/incidents/" + incidentID + "/resolve"},
		{http.MethodGet, "/api/v1/incidents"},
		{http.MethodGet, "/api/v1/devices"},
		{http.MethodGet, "/api/v1/policies"},
		{http.MethodGet, "/api/v1/tenant"},
		{http.MethodGet, "/api/v1/api-keys"},
	} {
		var rec = f.do(t, c.method, c.path, events)
		if c.method == http.MethodPost {
			rec = f.postJSON(t, c.path, events, map[string]any{"reason": "x"})
		}
		if rec.Code != http.StatusForbidden {
			t.Errorf("events:read on %s %s: status = %d, want 403 (body %s)", c.method, c.path, rec.Code, rec.Body)
			continue
		}
		if msg := decode(t, rec.Body)["error"]; msg != "token scope does not allow this" {
			t.Errorf("%s %s: error = %v", c.method, c.path, msg)
		}
	}

	// A write scope reaches the handler: a made-up incident id is a 404
	// from the handler, not a 403 from the scope check.
	writer, _ := f.createAPIKey(t, "token-a", "soar-hook", []string{"incidents:read", "incidents:write"}, 90)
	if rec := f.postJSON(t, "/api/v1/incidents/"+incidentID+"/resolve", writer, map[string]any{"reason": "x"}); rec.Code == http.StatusForbidden {
		t.Errorf("incidents:write on resolve: status = %d, body %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents", writer); rec.Code != http.StatusOK {
		t.Errorf("incidents:read on GET /api/v1/incidents: status = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/events", writer); rec.Code != http.StatusForbidden {
		t.Errorf("incident scopes on GET /api/v1/events: status = %d, want 403", rec.Code)
	}
}

// TestAScopeNeverAddsToTheRole: policies:write needs the admin role, which
// the key's service account gets -- but a scope on an analyst-role account
// (the role every other scope maps to) never lets it past requireAdmin.
func TestAScopeNeverAddsToTheRole(t *testing.T) {
	f := newFixture(t)
	writer, _ := f.createAPIKey(t, "token-a", "ci-policy-lint", []string{"policies:read", "policies:write"}, 90)

	rec := f.do(t, http.MethodGet, "/api/v1/api-keys", "token-a")
	keys := decode(t, rec.Body)["keys"].([]any)
	if role := keys[0].(map[string]any)["role"]; role != "admin" {
		t.Errorf("policies:write key role = %v, want admin", role)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policies", writer); rec.Code != http.StatusOK {
		t.Errorf("policies:read: status = %d", rec.Code)
	}
	// Admin-role or not, the scope does not name the audit log.
	if rec := f.do(t, http.MethodGet, "/api/v1/audit", writer); rec.Code != http.StatusForbidden {
		t.Errorf("policy key reading the audit log: status = %d, want 403", rec.Code)
	}
}

func TestALegacyTokenKeepsEverythingItsRoleAllows(t *testing.T) {
	f := newFixture(t)
	_, legacy := f.createServiceAccount(t, "legacy-bot@alpha.example", "analyst")
	for _, path := range []string{"/api/v1/tenant", "/api/v1/events", "/api/v1/incidents"} {
		if rec := f.do(t, http.MethodGet, path, legacy); rec.Code != http.StatusOK {
			t.Errorf("legacy token on %s: status = %d, want 200", path, rec.Code)
		}
	}
	// And it appears on the keys list as unscoped, with no prefix invented.
	rec := f.do(t, http.MethodGet, "/api/v1/api-keys", "token-a")
	keys := decode(t, rec.Body)["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("listed %d keys, want the legacy token", len(keys))
	}
	row := keys[0].(map[string]any)
	if scopes, _ := row["scopes"].([]any); len(scopes) != 0 || row["prefix"] != "" || row["name"] != "ci" {
		t.Errorf("legacy row = %v", row)
	}
}

func TestAKeyNameReusesItsServiceAccount(t *testing.T) {
	f := newFixture(t)
	f.createAPIKey(t, "token-a", "splunk-pull", []string{"events:read"}, 30)
	f.createAPIKey(t, "token-a", "splunk-pull", []string{"incidents:read"}, 30)

	rec := f.do(t, http.MethodGet, "/api/v1/service-accounts", "token-a")
	accounts := decode(t, rec.Body)["service_accounts"].([]any)
	if len(accounts) != 1 {
		t.Errorf("two keys of one name made %d service accounts, want 1", len(accounts))
	}

	// A name whose account holds a different role is refused, not widened.
	rec = f.postJSON(t, "/api/v1/api-keys", "token-a", map[string]any{
		"name": "splunk-pull", "scopes": []string{"policies:write"}, "expires_in_days": 30,
	})
	if rec.Code != http.StatusConflict {
		t.Errorf("role-changing reuse: status = %d, want 409 (body %s)", rec.Code, rec.Body)
	}
}

func TestAPIKeyLimitsReportTheConfiguredThrottle(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/api-keys/limits", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	requests := decode(t, rec.Body)["requests"].(map[string]any)
	if requests["limit"] != float64(600) || requests["window_seconds"] != float64(60) {
		t.Errorf("limits = %v, want 600 per 60s", requests)
	}
	if observed, present := requests["observed"]; !present || observed != nil {
		t.Errorf("observed = %v, want an explicit null", observed)
	}
	if note, _ := requests["note"].(string); note == "" {
		t.Error("a null observation must say why")
	}
}
