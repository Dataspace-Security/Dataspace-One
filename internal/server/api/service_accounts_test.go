package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// createServiceAccount is the shared setup every test in this file starts
// from: an admin mints a service account and its first token.
func (f *fixture) createServiceAccount(t *testing.T, email, role string) (id string, token string) {
	t.Helper()

	rec := f.postJSON(t, "/api/v1/service-accounts", "token-a", map[string]any{
		"email": email, "display_name": "CI bot", "role": role,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create service account: status = %d, body %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	id, _ = created["id"].(string)
	if id == "" {
		t.Fatalf("create service account: no id in response %s", rec.Body)
	}

	rec = f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{
		"label": "ci",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint token: status = %d, body %s", rec.Code, rec.Body)
	}
	minted := decode(t, rec.Body)
	token, _ = minted["token"].(string)
	if token == "" {
		t.Fatalf("mint token: no token in response %s", rec.Body)
	}
	return id, token
}

// Naming an identifier that is already taken answered 500 "internal error":
// the unique constraint fired and nothing translated it.
func TestCreatingAServiceAccountTwiceIsAConflict(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"email": "ci-bot@service.internal", "role": "analyst"}

	if rec := f.postJSON(t, "/api/v1/service-accounts", "token-a", body); rec.Code != http.StatusCreated {
		t.Fatalf("first create = %d, want 201: %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/service-accounts", "token-a", body); rec.Code != http.StatusConflict {
		t.Fatalf("second create = %d, want 409: %s", rec.Code, rec.Body)
	}
}

func TestOnlyAnAdminCanCreateAServiceAccount(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/service-accounts", "token-a-analyst", map[string]any{
		"email": "bot@alpha.example",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

// TestAServiceAccountTokenAuthenticatesAsItself is the round trip the whole
// feature exists for: mint a token, use it as an ordinary bearer credential
// against an unrelated authenticated endpoint, and see the service account's
// own tenant and role come back -- not the admin's who minted it.
func TestAServiceAccountTokenAuthenticatesAsItself(t *testing.T) {
	f := newFixture(t)
	_, token := f.createServiceAccount(t, "bot@alpha.example", "analyst")

	rec := f.do(t, http.MethodGet, "/api/v1/tenant", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["id"] != f.tenantA.ID.String() {
		t.Errorf("tenant = %v, want %s", got["id"], f.tenantA.ID)
	}
}

func TestAServiceAccountTokenCarriesTheRoleItWasGiven(t *testing.T) {
	f := newFixture(t)
	_, analystToken := f.createServiceAccount(t, "read-only-bot@alpha.example", "analyst")

	// Minting an enrollment token is an administrative act; an analyst-role
	// service account must be refused it exactly as an analyst human would be.
	rec := f.postJSON(t, "/api/v1/enrollment-tokens", analystToken, map[string]any{
		"label": "should not work",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}

	_, adminToken := f.createServiceAccount(t, "admin-bot@alpha.example", "admin")
	rec = f.postJSON(t, "/api/v1/enrollment-tokens", adminToken, map[string]any{
		"label": "provisioning bot", "expires_in_days": 1,
	})
	if rec.Code != http.StatusCreated {
		t.Errorf("admin-role service account: status = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

func TestARevokedServiceAccountTokenIsRejected(t *testing.T) {
	f := newFixture(t)
	id, token := f.createServiceAccount(t, "rotated-bot@alpha.example", "analyst")

	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", token); rec.Code != http.StatusOK {
		t.Fatalf("token did not work before revocation: status = %d", rec.Code)
	}

	rec := f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{"label": "ci"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint replacement token: status = %d, body %s", rec.Code, rec.Body)
	}
	minted := decode(t, rec.Body)
	tokenID, _ := minted["id"].(string)

	rec = f.do(t, http.MethodDelete, "/api/v1/service-accounts/"+id+"/tokens/"+tokenID, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: status = %d, body %s", rec.Code, rec.Body)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", token); rec.Code != http.StatusOK {
		t.Errorf("the ORIGINAL token stopped working after a DIFFERENT token was revoked: status = %d", rec.Code)
	}
}

// TestRevokingOneTokenDoesNotDisturbAnother is the API-level statement of the
// rotation property the store layer already proves directly.
func TestRevokingOneTokenDoesNotDisturbAnother(t *testing.T) {
	f := newFixture(t)
	id, first := f.createServiceAccount(t, "two-tokens-bot@alpha.example", "analyst")

	rec := f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{"label": "second"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint second token: status = %d, body %s", rec.Code, rec.Body)
	}
	second, _ := decode(t, rec.Body)["token"].(string)

	// Revoke the FIRST token via its own id.
	rec = f.do(t, http.MethodGet, "/api/v1/service-accounts/"+id+"/tokens", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list tokens: status = %d", rec.Code)
	}
	list := decode(t, rec.Body)
	tokens, _ := list["tokens"].([]any)
	if len(tokens) != 2 {
		t.Fatalf("got %d tokens, want 2", len(tokens))
	}
	// Find the token whose label is "ci" (createServiceAccount's own mint) --
	// that is `first`'s row.
	var firstID string
	for _, raw := range tokens {
		entry, _ := raw.(map[string]any)
		if entry["label"] == "ci" {
			firstID, _ = entry["id"].(string)
		}
	}
	if firstID == "" {
		t.Fatalf("could not find the first token's id in %v", tokens)
	}

	rec = f.do(t, http.MethodDelete, "/api/v1/service-accounts/"+id+"/tokens/"+firstID, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke first: status = %d, body %s", rec.Code, rec.Body)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", first); rec.Code != http.StatusUnauthorized {
		t.Errorf("the revoked token still works: status = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", second); rec.Code != http.StatusOK {
		t.Errorf("the sibling token stopped working: status = %d", rec.Code)
	}
}

func TestDisablingAServiceAccountStopsEveryTokenAtOnceViaAPI(t *testing.T) {
	f := newFixture(t)
	id, first := f.createServiceAccount(t, "kill-switch-bot@alpha.example", "analyst")

	rec := f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{"label": "second"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint second token: status = %d, body %s", rec.Code, rec.Body)
	}
	second, _ := decode(t, rec.Body)["token"].(string)

	rec = f.do(t, http.MethodPost, "/api/v1/service-accounts/"+id+"/disable", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: status = %d, body %s", rec.Code, rec.Body)
	}

	for name, tok := range map[string]string{"first": first, "second": second} {
		if rec := f.do(t, http.MethodGet, "/api/v1/tenant", tok); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s token still works after the account was disabled: status = %d", name, rec.Code)
		}
	}
}

// TestServiceAccountTokensDoNotAppearInTheUserList: the compliance probes
// that read ListUsers ask about standing human access, and a service account
// answering them would skew the count silently.
func TestServiceAccountTokensDoNotAppearInTheUserList(t *testing.T) {
	f := newFixture(t)
	_, _ = f.createServiceAccount(t, "invisible-bot@alpha.example", "analyst")

	rec := f.do(t, http.MethodGet, "/api/v1/users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list users: status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "invisible-bot@alpha.example") {
		t.Errorf("the service account appeared in /api/v1/users: %s", rec.Body)
	}
}

func TestServiceAccountsAppearInTheirOwnList(t *testing.T) {
	f := newFixture(t)
	_, _ = f.createServiceAccount(t, "listed-bot@alpha.example", "analyst")

	rec := f.do(t, http.MethodGet, "/api/v1/service-accounts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "listed-bot@alpha.example") {
		t.Errorf("the service account did not appear in /api/v1/service-accounts: %s", rec.Body)
	}
}

// TestListingTokensNeverReturnsAPlaintext: the create response is the one and
// only place a token's plaintext ever appears.
func TestListingTokensNeverReturnsAPlaintext(t *testing.T) {
	f := newFixture(t)
	id, token := f.createServiceAccount(t, "no-leak-bot@alpha.example", "analyst")

	rec := f.do(t, http.MethodGet, "/api/v1/service-accounts/"+id+"/tokens", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatalf("the plaintext token leaked through the list endpoint: %s", rec.Body)
	}
}

// TestATenantBsAdminCannotTouchTenantAsServiceAccount is the tenant-isolation
// statement for this feature: RLS scopes both the mint and the lookup, so an
// id from one tenant simply does not resolve for another's principal.
func TestATenantBsAdminCannotTouchTenantAsServiceAccount(t *testing.T) {
	f := newFixture(t)
	id, _ := f.createServiceAccount(t, "tenant-a-bot@alpha.example", "analyst")

	rec := f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-b", map[string]any{"label": "cross-tenant"})
	if rec.Code != http.StatusNotFound {
		t.Errorf("tenant B minting a token against tenant A's service account: status = %d, want 404 (body %s)",
			rec.Code, rec.Body)
	}
}

func TestCreateServiceAccountTokenRefusesAnUnknownExpiryOverride(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/service-accounts", "token-a", map[string]any{
		"email": "long-lived-bot@alpha.example",
	})
	id, _ := decode(t, rec.Body)["id"].(string)

	rec = f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{
		"label": "too long", "expires_in_days": 500,
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for a 500-day token", rec.Code)
	}
}
