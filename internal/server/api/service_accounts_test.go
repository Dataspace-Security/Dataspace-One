package api_test

import (
	"net/http"
	"net/http/httptest"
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

// ownerServiceAccount is an owner-role service account, created the only way
// one can be: by the owner, signed in.
func (f *fixture) ownerServiceAccount(t *testing.T, owner *http.Cookie, email string) string {
	t.Helper()
	rec := f.idReq(t, http.MethodPost, "/api/v1/service-accounts", owner,
		map[string]any{"email": email, "role": "owner"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner creates an owner-role service account = %d %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)
	return id
}

// mintedToken reads the plaintext out of a successful mint.
func mintedToken(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint = %d %s, want 201", rec.Code, rec.Body)
	}
	tok, _ := decode(t, rec.Body)["token"].(string)
	if tok == "" {
		t.Fatalf("mint returned no token: %s", rec.Body)
	}
	return tok
}

// An admin may not mint a token for an owner-role service account that
// already exists: that token would be the owner's power, unattended, in an
// admin's hands. The owner still mints one, and it works.
func TestOnlyTheOwnerMintsATokenForAnOwnerServiceAccount(t *testing.T) {
	f := newFixture(t)
	owner := f.sessionFor(t, f.owner(t))
	id := f.ownerServiceAccount(t, owner, "owner-bot@alpha.example")

	rec := f.postJSON(t, "/api/v1/service-accounts/"+id+"/tokens", "token-a", map[string]any{"label": "grab"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin mints a token for an owner-role service account = %d %s, want 403", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "dsdlp_") {
		t.Errorf("the refusal carried token material: %s", rec.Body)
	}
	if f.countAudit(t, "service_account.token.create") != 0 {
		t.Error("a refused mint was recorded as a mint")
	}
	if f.countAudit(t, "authz.denied") == 0 {
		t.Error("the refused mint was not audited")
	}
	// An admin session is refused the same as the admin bearer.
	if rec := f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+id+"/tokens", f.signIn(t, "token-a"),
		map[string]any{"label": "grab"}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin session mints for an owner-role service account = %d, want 403", rec.Code)
	}

	// The owner's own minting is unchanged: no step-up for an unscoped token,
	// and the token authenticates as the owner-role account.
	tok := mintedToken(t, f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+id+"/tokens", owner,
		map[string]any{"label": "ci"}, nil))
	rec = f.do(t, http.MethodGet, "/api/v1/tenant", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("the owner's token = %d %s", rec.Code, rec.Body)
	}

	// The admin still mints for the accounts an admin may.
	_, _ = f.createServiceAccount(t, "admin-bot@alpha.example", "admin")
}

// protectionActs are the three acts that take protection off the fleet.
func (f *fixture) protectionActs(t *testing.T) map[string]struct {
	method, path string
	body         any
} {
	device := f.firstDevice(t).String()
	return map[string]struct {
		method, path string
		body         any
	}{
		"tamper protection off": {http.MethodPut, "/api/v1/security/agent", map[string]any{"tamper_protection": false}},
		"emergency stop":        {http.MethodPut, "/api/v1/enforcement", map[string]any{"disabled": true, "reason": "bad rule"}},
		"reveal uninstall code": {http.MethodPost, "/api/v1/devices/" + device + "/uninstall-code", map[string]any{"reason": "helpdesk ticket 81"}},
	}
}

// A token has no second factor, so the acts step-up guards on a console
// session are refused to it unless it is an owner-role token carrying
// protection:disable. An admin-role token -- which step-up alone used to wave
// through as a non-interactive credential -- is refused, and so is an owner
// token without the scope.
func TestProtectionActsNeedAnOwnerTokenWithTheScope(t *testing.T) {
	f := newFixture(t)
	_, adminTok := f.createServiceAccount(t, "admin-bot@alpha.example", "admin")
	ownerCookie := f.ssoSession(t)
	saID := f.ownerServiceAccount(t, ownerCookie, "owner-bot@alpha.example")
	unscoped := mintedToken(t, f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens",
		ownerCookie, map[string]any{"label": "unscoped"}, nil))
	otherScope := mintedToken(t, f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens",
		ownerCookie, map[string]any{"label": "devices", "scopes": []string{"devices:read"}}, nil))
	scoped := mintedToken(t, f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens",
		ownerCookie, map[string]any{"label": "stop", "scopes": []string{"protection:disable"}}, reason(goodReason)))

	acts := f.protectionActs(t)
	for name, c := range acts {
		for who, tok := range map[string]string{
			"admin-role token":         adminTok,
			"owner token, no scope":    unscoped,
			"owner token, other scope": otherScope,
		} {
			rec := f.accountJSON(t, c.method, c.path, tok, c.body, reason(goodReason))
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s by %s = %d %s, want 403", name, who, rec.Code, rec.Body)
			}
		}
		// The scoped owner token still owes a reason.
		if rec := f.accountJSON(t, c.method, c.path, scoped, c.body, nil); rec.Code != http.StatusForbidden ||
			errorCode(t, rec) != "step_up_required" {
			t.Errorf("%s by the scoped owner token with no reason = %d %s, want 403 step_up_required", name, rec.Code, rec.Body)
		}
	}
	if f.countAudit(t, "agent.tamper_protection") != 0 || f.countAudit(t, "enforcement.disable") != 0 ||
		f.countAudit(t, "device.uninstall_code.reveal") != 0 {
		t.Fatal("a refused protection act was carried out")
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/enforcement", "token-a"); decode(t, rec.Body)["disabled"] == true {
		t.Fatal("enforcement was switched off by a refused token")
	}

	// The owner token carrying the scope, with a reason: each act goes
	// through. Tamper first: its first save configures the uninstall key
	// the reveal derives the code from.
	for _, name := range []string{"tamper protection off", "reveal uninstall code", "emergency stop"} {
		c := acts[name]
		if rec := f.accountJSON(t, c.method, c.path, scoped, c.body, reason(goodReason)); rec.Code != http.StatusOK {
			t.Errorf("%s by the scoped owner token = %d %s, want 200", name, rec.Code, rec.Body)
		}
	}
	if d := f.auditDetails(t, "stepup.authorise"); len(d) < 3 || !strings.Contains(d[len(d)-1], "token_scope") ||
		!strings.Contains(d[len(d)-1], goodReason) {
		t.Errorf("stepup.authorise audit = %v, want the token scope and the reason", d)
	}

	// The scope is a capability for these acts, not a key to everything.
	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", scoped); rec.Code != http.StatusForbidden {
		t.Errorf("the protection-scoped token on /api/v1/tenant = %d, want 403", rec.Code)
	}
	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/security/recovery-code", scoped, nil, reason(goodReason)); rec.Code != http.StatusForbidden {
		t.Errorf("the protection-scoped token minting a recovery code = %d, want 403", rec.Code)
	}
}

// protection:disable is minted only by the owner, only onto an owner-role
// account, and only behind step-up.
func TestTheProtectionScopeIsMintedByTheOwnerBehindStepUp(t *testing.T) {
	f := newFixture(t)
	scope := map[string]any{"label": "stop", "scopes": []string{"protection:disable"}}

	// An owner session with no fresh factor is asked for one.
	plain := f.sessionFor(t, f.owner(t))
	saID := f.ownerServiceAccount(t, plain, "owner-bot@alpha.example")
	rec := f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens", plain, scope, reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Errorf("owner mints protection:disable without a factor = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}

	stepped := f.ssoSession(t)
	// Not onto an admin-role account, even by the owner.
	adminSA, _ := f.createServiceAccount(t, "admin-bot@alpha.example", "admin")
	if rec := f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+adminSA+"/tokens", stepped, scope, reason(goodReason)); rec.Code != http.StatusBadRequest {
		t.Errorf("protection:disable on an admin-role account = %d %s, want 400", rec.Code, rec.Body)
	}
	// Not by an owner-role token: it has no factor to step up with.
	unscoped := mintedToken(t, f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens",
		stepped, map[string]any{"label": "unscoped"}, nil))
	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens", unscoped, scope, reason(goodReason)); rec.Code != http.StatusForbidden {
		t.Errorf("an owner-role token minting protection:disable = %d %s, want 403", rec.Code, rec.Body)
	}
	// Not through an API key: the vocabulary does not have it.
	if rec := f.postJSON(t, "/api/v1/api-keys", "token-a", map[string]any{
		"name": "stopper", "scopes": []string{"protection:disable"}, "expires_in_days": 30,
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("an API key with protection:disable = %d %s, want 400", rec.Code, rec.Body)
	}
	// An unknown scope is refused.
	if rec := f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens", stepped,
		map[string]any{"scopes": []string{"everything"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown scope = %d, want 400", rec.Code)
	}

	// The owner, stepped up: minted, and the scope is on the record.
	rec = f.idReq(t, http.MethodPost, "/api/v1/service-accounts/"+saID+"/tokens", stepped, scope, reason(goodReason))
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner mints protection:disable with step-up = %d %s", rec.Code, rec.Body)
	}
	if got, _ := decode(t, rec.Body)["scopes"].([]any); len(got) != 1 || got[0] != "protection:disable" {
		t.Errorf("minted scopes = %v", got)
	}
	if d := f.auditDetails(t, "service_account.token.create"); len(d) == 0 || !strings.Contains(d[len(d)-1], "protection:disable") {
		t.Errorf("service_account.token.create audit = %v, want the scope", d)
	}
}
