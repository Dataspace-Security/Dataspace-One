package api_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// M1 (2026-11-28): nobody becomes an Owner or Admin without a second person
// when role.grant_admin is two_person -- through OIDC, SAML, SCIM, a service
// account or an API key as much as through the Members page.

/* --- helpers -------------------------------------------------------------- */

// pendingGrants counts tenant A's pending role.grant_admin requests that
// replay route.
func (f *fixture) pendingGrants(t *testing.T, route string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select count(*) from change_approvals
		where tenant_id = $1 and action = 'role.grant_admin' and status = 'pending'
		  and params->>'route' = $2`, f.tenantA.ID, route).Scan(&n); err != nil {
		t.Fatalf("count pending grants: %v", err)
	}
	return n
}

// newestGrant is the newest pending role.grant_admin request for route, with
// its params.
func (f *fixture) newestGrant(t *testing.T, route string) (string, map[string]any) {
	t.Helper()
	var (
		id     uuid.UUID
		params string
	)
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select id, params::text from change_approvals
		where tenant_id = $1 and action = 'role.grant_admin' and status = 'pending'
		  and params->>'route' = $2
		order by requested_at desc limit 1`, f.tenantA.ID, route).Scan(&id, &params); err != nil {
		t.Fatalf("newest %s grant: %v", route, err)
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(params), &p)
	return id.String(), p
}

// memberRow is tenant A's Members row for email, as the admin reads it.
func (f *fixture) memberRow(t *testing.T, email string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list users = %d %s", rec.Code, rec.Body)
	}
	for _, u := range decode(t, rec.Body)["users"].([]any) {
		row := u.(map[string]any)
		if row["email"] == email {
			return row
		}
	}
	t.Fatalf("no member %s", email)
	return nil
}

// tenantBSeesNothing checks a request filed in tenant A is invisible to, and
// cannot be decided from, tenant B.
func (f *fixture) tenantBSeesNothing(t *testing.T, id string) {
	t.Helper()
	list := f.do(t, http.MethodGet, changeBackend+"?status=pending", "token-b")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), id) {
		t.Fatalf("tenant B's queue = %d %s, must not show tenant A's request", list.Code, list.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-b", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B approving tenant A's request = %d, want 404", rec.Code)
	}
}

/* --- service accounts and API keys --------------------------------------- */

func TestAnAdminServiceAccountWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture

	// Off: created at once, as before, and audited.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/service-accounts", "token-a",
		map[string]any{"email": "ci@alpha.example", "role": "admin"}); rec.Code != http.StatusCreated {
		t.Fatalf("off: admin service account = %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "service_account.create") != 1 {
		t.Fatal("off: the admin service account was not audited")
	}

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	// An analyst-level one is not a grant: still created at once.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/service-accounts", "token-a",
		map[string]any{"email": "reader@alpha.example", "role": "analyst"}); rec.Code != http.StatusCreated {
		t.Fatalf("analyst service account = %d %s", rec.Code, rec.Body)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/service-accounts", "token-a",
		map[string]any{"email": "deployer-bot@alpha.example", "role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("on: admin service account = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	if _, err := f.env.DB.UserByEmail(t.Context(), f.tenantA.ID, "deployer-bot@alpha.example"); err == nil {
		t.Fatal("the admin service account exists before anyone approved it")
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a-owner")
	if f.countAudit(t, "service_account.create") != 3 {
		t.Error("the approved service account was not audited")
	}
	accounts := f.do(t, http.MethodGet, "/api/v1/service-accounts", "token-a").Body.String()
	if !strings.Contains(accounts, "deployer-bot@alpha.example") {
		t.Fatalf("after approval, service accounts = %s", accounts)
	}
}

func TestAnAdminLevelAPIKeyAccountWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	// Off: an admin-level key is minted at once.
	f.createAPIKey(t, "token-a", "policy-sync", []string{"policies:write"}, 30)

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	// An analyst-level key is not a grant.
	f.createAPIKey(t, "token-a", "splunk-pull", []string{"events:read"}, 30)
	// A key on the admin-level account that already exists is not a new grant.
	f.createAPIKey(t, "token-a", "policy-sync", []string{"policies:write"}, 30)

	body := map[string]any{"name": "okta-scim", "scopes": []string{"scim"}, "expires_in_days": 30}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/api-keys", "token-a", body)
	if rec.Code != http.StatusAccepted || strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("on: admin-level key = %d %s, want 202 with no token", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if !strings.Contains(got["message"].(string), "create the key again") {
		t.Errorf("message = %q, want it to say what happens next", got["message"])
	}
	id := got["approval_id"].(string)
	// Asking again while it waits does not file a second request.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/api-keys", "token-a", body); rec.Code != http.StatusAccepted {
		t.Fatalf("second ask = %d", rec.Code)
	}
	if n := f.pendingGrants(t, "api_key.account"); n != 1 {
		t.Fatalf("pending api_key.account requests = %d, want 1", n)
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a-owner")
	if f.countAudit(t, "api_key.account_create") != 1 {
		t.Error("the approved key account was not audited")
	}
	// Now the key is minted on the approved account.
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 30)
	if token == "" {
		t.Fatal("no token after approval")
	}
}

/* --- OIDC ----------------------------------------------------------------- */

func TestTheOIDCDefaultRoleAdminWaitsForASecondPerson(t *testing.T) {
	f := newFixture(t)
	body := ssoBody()
	body["provision_users"] = true
	body["default_role"] = "admin"

	// Off: saved as asked.
	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", f.ssoSession(t), body, reason(goodReason))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "pending_approval") {
		t.Fatalf("off: save = %d %s", rec.Code, rec.Body)
	}
	if cfg, _ := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); cfg.DefaultRole != "admin" {
		t.Fatalf("off: default role = %q", cfg.DefaultRole)
	}
	if got := f.lastAuditDetail(t, "oidc.configure")["default_role"]; got != "admin" {
		t.Errorf("off: audited default role = %v", got)
	}

	// Lowering is never held.
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	body["default_role"] = "auditor"
	if rec := f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", f.ssoSession(t), body, reason(goodReason)); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), "pending_approval") {
		t.Fatalf("lowering = %d %s", rec.Code, rec.Body)
	}

	// Raising to Admin: the save applies (with its recovery code), the
	// default role waits.
	body["default_role"] = "admin"
	rec = f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", f.ssoSession(t), body, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("on: save = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if code, _ := got["recovery_code"].(string); code == "" {
		t.Fatal("the held save did not hand the owner the recovery code")
	}
	pending, _ := got["pending_approval"].(map[string]any)
	id, _ := pending["approval_id"].(string)
	if id == "" || !strings.Contains(pending["message"].(string), "Auditor") {
		t.Fatalf("pending = %v", pending)
	}
	if cfg, _ := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); cfg.DefaultRole != "auditor" {
		t.Fatalf("on: default role before approval = %q, want the old one", cfg.DefaultRole)
	}
	if got := f.lastAuditDetail(t, "oidc.configure")["default_role_held"]; got != "admin" {
		t.Errorf("held default not audited: %v", got)
	}
	// Saving the same again does not file a second request.
	f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", f.ssoSession(t), body, reason(goodReason))
	if n := f.pendingGrants(t, "oidc.default_role"); n != 1 {
		t.Fatalf("pending default-role requests = %d, want 1", n)
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a")
	if cfg, _ := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); cfg.DefaultRole != "admin" {
		t.Fatalf("after approval default role = %q", cfg.DefaultRole)
	}
	if f.countAudit(t, "oidc.default_role") != 1 {
		t.Error("the approved default role was not audited")
	}
}

// apiTestIdP is a minimal real OpenID provider (discovery, JWKS, token) for
// driving the console's own OIDC callback.
type apiTestIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	email  string
	nonce  string
}

func newAPITestIdP(t *testing.T) *apiTestIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &apiTestIdP{key: key}
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u := idp.server.URL
		write(w, map[string]any{
			"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token",
			"jwks_uri": u + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		write(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: idp.key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		clientID, _, ok := r.BasicAuth()
		if !ok {
			clientID = r.Form.Get("client_id")
		}
		now := time.Now()
		claims, _ := json.Marshal(map[string]any{
			"iss": idp.server.URL, "sub": "sub-" + idp.email, "aud": clientID,
			"exp": now.Add(time.Hour).Unix(), "iat": now.Add(-time.Minute).Unix(),
			"nonce": idp.nonce, "email": idp.email, "name": "New Person",
		})
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: idp.key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		obj, err := signer.Sign(claims)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		tok, _ := obj.CompactSerialize()
		write(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": tok})
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

// oidcSignIn runs start and the callback as email.
func (f *fixture) oidcSignIn(t *testing.T, idp *apiTestIdP, email string) *httptest.ResponseRecorder {
	t.Helper()
	source := "test-" + uuid.NewString()
	start := f.oidcGetFrom(t, "/api/v1/auth/oidc/start?tenant="+f.tenantA.Slug, source)
	if start.Code != http.StatusFound {
		t.Fatalf("start = %d %s", start.Code, start.Header().Get("Location"))
	}
	loc, err := url.Parse(start.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), idp.server.URL) {
		t.Fatalf("start went to %q", start.Header().Get("Location"))
	}
	idp.email, idp.nonce = email, loc.Query().Get("nonce")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	req.Header.Set("X-Forwarded-For", source)
	for _, c := range start.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestAnOIDCSignInAsAdminWaitsForASecondPerson(t *testing.T) {
	idp := newAPITestIdP(t)
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		o.OIDC = oidc.New(env.DB, o.Sealer, "https://console.example", time.Now)
	})
	secret, err := oidc.SealSecret(context.Background(), f.sealer, "client-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.PutOIDCConfig(t.Context(), store.OIDCConfig{
		TenantID: f.tenantA.ID, Issuer: idp.server.URL, ClientID: "console", ClientSecret: secret,
		ProvisionUsers: true, DefaultRole: "admin",
	}); err != nil {
		t.Fatal(err)
	}

	// Off: created as Admin, as before, and audited.
	rec := f.oidcSignIn(t, idp, "early@alpha.example")
	if sessionCookieOf(rec) == nil {
		t.Fatalf("off: sign-in = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if u := f.userIn(t, "early@alpha.example"); u.Role != "admin" {
		t.Fatalf("off: provisioned role = %q", u.Role)
	}
	if d := f.lastAuditDetail(t, "user.provision"); d["via"] != "oidc" || d["role"] != "admin" {
		t.Errorf("off: provision audit = %v", d)
	}

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec = f.oidcSignIn(t, idp, "late@alpha.example")
	if sessionCookieOf(rec) == nil {
		t.Fatalf("on: sign-in = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	late := f.userIn(t, "late@alpha.example")
	if late.Role != "analyst" {
		t.Fatalf("on: provisioned role = %q, want analyst until approved", late.Role)
	}
	id, params := f.newestGrant(t, "user.role")
	if params["via"] != "oidc" || params["role"] != "admin" || !strings.Contains(params["summary"].(string), "late@alpha.example") {
		t.Fatalf("filed = %v", params)
	}
	if d := f.lastAuditDetail(t, "user.elevation_held"); d["email"] != "late@alpha.example" || d["via"] != "oidc" || d["granted_role"] != "analyst" {
		t.Errorf("held audit = %v", d)
	}
	// Signing in again files nothing more, and does not change the role.
	f.oidcSignIn(t, idp, "late@alpha.example")
	if n := f.pendingGrants(t, "user.role"); n != 1 {
		t.Fatalf("pending after a second sign-in = %d, want 1", n)
	}
	// An existing Admin signing in keeps Admin.
	f.oidcSignIn(t, idp, "early@alpha.example")
	if u := f.userIn(t, "early@alpha.example"); u.Role != "admin" {
		t.Fatalf("an existing admin became %q", u.Role)
	}
	if pr, _ := f.memberRow(t, "late@alpha.example")["pending_role"].(map[string]any); pr["via"] != "oidc" || pr["role"] != "admin" {
		t.Errorf("members row pending_role = %v", pr)
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a")
	if u := f.userIn(t, "late@alpha.example"); u.Role != "admin" {
		t.Fatalf("after approval role = %q", u.Role)
	}
	if f.memberRow(t, "late@alpha.example")["pending_role"] != nil {
		t.Error("the members row still says the grant is waiting")
	}
}

/* --- SAML ----------------------------------------------------------------- */

func TestASAMLAdminMappingWaitsForASecondPerson(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, map[string]any{"provision_users": true, "group_roles": map[string]string{"Readers": "auditor"}})
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)

	got := f.configureSAML(t, idp, map[string]any{
		"provision_users": true, "default_role": "auditor",
		"group_roles": map[string]string{"Readers": "analyst", "DLP-Admins": "admin"},
	})
	pending, _ := got["pending_approval"].(map[string]any)
	id, _ := pending["approval_id"].(string)
	if id == "" || got["recovery_code"] == "" {
		t.Fatalf("held save = %v", got)
	}
	roles := got["group_roles"].(map[string]any)
	if roles["Readers"] != "analyst" || roles["DLP-Admins"] != nil {
		t.Fatalf("saved mapping = %v, want Readers applied and DLP-Admins held", roles)
	}
	if held := f.lastAuditDetail(t, "saml.configure")["roles_held"]; held == nil {
		t.Error("the held mapping was not audited")
	}
	// D6: the person who saved it asked for it, not the identity provider.
	a, _ := f.env.DB.GetChangeApproval(t.Context(), f.tenantA.ID, mustUUID(t, id))
	if facts, _ := heldFacts(t, f, id); facts["Asked for by"] != a.RequestedByEmail+", saving the SAML settings" {
		t.Errorf("Asked for by = %q, want the saver %s", facts["Asked for by"], a.RequestedByEmail)
	}
	// Someone in the held group signs in meanwhile: no Admin.
	f.samlSignIn(t, idp, "eager@alpha.example", "DLP-Admins")
	if u := f.userIn(t, "eager@alpha.example"); u.Role != "auditor" {
		t.Fatalf("before approval role = %q, want the default", u.Role)
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a")
	cfg, err := f.env.DB.SAMLConfigByTenant(t.Context(), f.tenantA.ID)
	if err != nil || cfg.GroupRoles["DLP-Admins"] != "admin" || cfg.GroupRoles["Readers"] != "analyst" {
		t.Fatalf("after approval mapping = %v (%v)", cfg.GroupRoles, err)
	}
	if f.countAudit(t, "saml.roles") != 1 {
		t.Error("the approved mapping was not audited")
	}

	// Removing the mapping is never held.
	got = f.configureSAML(t, idp, map[string]any{"provision_users": true, "group_roles": map[string]string{}})
	if got["pending_approval"] != nil {
		t.Fatalf("removing a mapping was held: %v", got)
	}
}

func TestASAMLSignInAsAdminWaitsForASecondPerson(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, map[string]any{
		"provision_users": true, "default_role": "auditor",
		"group_roles": map[string]string{"DLP-Admins": "admin"},
	})
	// Off: Admin straight from the group, audited.
	f.samlSignIn(t, idp, "first@alpha.example", "DLP-Admins")
	if u := f.userIn(t, "first@alpha.example"); u.Role != "admin" {
		t.Fatalf("off: role = %q", u.Role)
	}
	if d := f.lastAuditDetail(t, "user.provision"); d["role"] != "admin" || d["via"] != "saml" {
		t.Errorf("off: provision audit = %v", d)
	}

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.samlSignIn(t, idp, "second@alpha.example", "Everyone", "DLP-Admins")
	if sessionCookieOf(rec) == nil {
		t.Fatalf("on: sign-in = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if u := f.userIn(t, "second@alpha.example"); u.Role != "analyst" {
		t.Fatalf("on: role = %q, want analyst until approved", u.Role)
	}
	id, params := f.newestGrant(t, "user.role")
	if params["via"] != "saml" || !strings.Contains(params["summary"].(string), "(from SAML)") {
		t.Fatalf("filed = %v", params)
	}
	f.samlSignIn(t, idp, "second@alpha.example", "DLP-Admins")
	if n := f.pendingGrants(t, "user.role"); n != 1 {
		t.Fatalf("pending after a second sign-in = %d, want 1", n)
	}
	// Existing Admins are never locked out or lowered.
	f.samlSignIn(t, idp, "first@alpha.example", "DLP-Admins")
	if u := f.userIn(t, "first@alpha.example"); u.Role != "admin" {
		t.Fatalf("an existing admin became %q", u.Role)
	}
	// The person cannot release their own grant, even holding a session.
	second := f.userIn(t, "second@alpha.example")
	if d := f.lastAuditDetail(t, "change_approval.request"); d["action"] != "role.grant_admin" {
		t.Errorf("request audit = %v", d)
	}
	var requester uuid.UUID
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `select requested_by from change_approvals where id = $1`, id).Scan(&requester); err != nil || requester != second.ID {
		t.Fatalf("requested_by = %v (%v), want the person themselves", requester, err)
	}
	f.tenantBSeesNothing(t, id)
	approve(t, f, id, "token-a")
	if u := f.userIn(t, "second@alpha.example"); u.Role != "admin" {
		t.Fatalf("after approval role = %q", u.Role)
	}
	if f.countAudit(t, "user.role_change") != 1 {
		t.Error("the approved grant was not audited as a role change")
	}
}

/* --- SCIM ----------------------------------------------------------------- */

func TestASCIMAdminWaitsForASecondPerson(t *testing.T) {
	f := newAuthzFixture(t).fixture
	// The key is minted while the setting is off (an admin-level account).
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)

	// Off: an Admin is provisioned as Admin, audited.
	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("off.admin@alpha.example", "admin"))
	if rec.Code != http.StatusCreated || f.userIn(t, "off.admin@alpha.example").Role != "admin" {
		t.Fatalf("off: create = %d %s", rec.Code, rec.Body)
	}
	if d := f.lastAuditDetail(t, "scim.user.create"); d["role"] != "admin" {
		t.Errorf("off: audit = %v", d)
	}

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec = f.scim(t, http.MethodPost, "/scim/v2/Users", token, scimUser("neha.s@alpha.example", "admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("on: create = %d %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	uid := created["id"].(string)
	if f.userIn(t, "neha.s@alpha.example").Role != "analyst" {
		t.Fatal("on: the SCIM admin was provisioned above analyst")
	}
	id, params := f.newestGrant(t, "user.role")
	if params["via"] != "scim" {
		t.Fatalf("filed = %v", params)
	}
	if d := f.lastAuditDetail(t, "user.elevation_held"); d["via"] != "scim" || d["already_waiting"] != false {
		t.Errorf("held audit = %v", d)
	}
	// The identity provider pushes the same again: once is enough.
	patch := map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "roles",
		"value": []map[string]any{{"value": "admin", "primary": true}}}}}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, patch); rec.Code != http.StatusOK {
		t.Fatalf("patch = %d %s", rec.Code, rec.Body)
	}
	if n := f.pendingGrants(t, "user.role"); n != 1 {
		t.Fatalf("pending after a repeated push = %d, want 1", n)
	}
	if d := f.lastAuditDetail(t, "user.elevation_held"); d["already_waiting"] != true {
		t.Errorf("repeat audit = %v", d)
	}
	f.tenantBSeesNothing(t, id)
	// Pushed with the SCIM key token-a's admin minted: a second person.
	approve(t, f, id, "token-a-owner")
	if f.userIn(t, "neha.s@alpha.example").Role != "admin" {
		t.Fatal("after approval the SCIM admin is not an admin")
	}

	// A demotion is never held.
	demote := map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "roles",
		"value": []map[string]any{{"value": "auditor", "primary": true}}}}}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+uid, token, demote); rec.Code != http.StatusOK ||
		f.userIn(t, "neha.s@alpha.example").Role != "auditor" {
		t.Fatalf("demotion = %d, role %q", rec.Code, f.userIn(t, "neha.s@alpha.example").Role)
	}
	if n := f.pendingGrants(t, "user.role"); n != 0 {
		t.Fatalf("a demotion filed a request: %d pending", n)
	}
}

func scimRoleGroup(name, role string, members ...string) map[string]any {
	ms := []map[string]any{}
	for _, m := range members {
		ms = append(ms, map[string]any{"value": m})
	}
	return map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": name, "members": ms,
		"urn:dssone:params:scim:schemas:extension:2.0:Group": map[string]any{"role": role},
	}
}

func TestASCIMGroupAdminMappingWaitsForASecondPerson(t *testing.T) {
	f := newAuthzFixture(t).fixture
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	analyst := f.userIn(t, "analyst@alpha.example")
	admin := f.userIn(t, "admin@alpha.example")
	auditor := f.userIn(t, "auditor@alpha.example")

	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, scimRoleGroup("DLP Admins", "admin", analyst.ID.String(), admin.ID.String()))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body)
	}
	g := decode(t, rec.Body)
	gid := g["id"].(string)
	if ext := g["urn:dssone:params:scim:schemas:extension:2.0:Group"].(map[string]any); ext["role"] != nil {
		t.Fatalf("the group was saved with the held mapping: %v", ext)
	} else if ext["pendingRole"] != "admin" || ext["pendingApprovalId"] == nil {
		// Govern N5: the groups page is told the mapping waits.
		t.Errorf("the held mapping is not marked pending: %v", ext)
	}
	if f.userIn(t, "analyst@alpha.example").Role != "analyst" {
		t.Fatal("a member became an admin before approval")
	}
	if f.userIn(t, "admin@alpha.example").Role != "admin" {
		t.Fatal("an existing admin lost the role")
	}
	if f.countAudit(t, "scim.group.role_held") != 1 {
		t.Error("the held mapping was not audited")
	}
	// The identity provider pushes the mapping again: once is enough.
	again := map[string]any{"Operations": []map[string]any{{"op": "replace",
		"path": "urn:dssone:params:scim:schemas:extension:2.0:Group:role", "value": "admin"}}}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+gid, token, again); rec.Code != http.StatusOK {
		t.Fatalf("repeat push = %d %s", rec.Code, rec.Body)
	}
	if n := f.pendingGrants(t, "scim.group_role"); n != 1 {
		t.Fatalf("pending group mappings = %d, want 1", n)
	}
	id, _ := f.newestGrant(t, "scim.group_role")
	f.tenantBSeesNothing(t, id)
	// The SCIM key's minter (token-a's admin) holds the key that filed it,
	// so cannot be the second person (final review 2, NEW-H1).
	if rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("the SCIM key's minter approving = %d %s, want 403", rec.Code, rec.Body)
	}
	// Read back, the group still says so until it is decided.
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Groups/"+gid, token, nil); !strings.Contains(rec.Body.String(), `"pendingRole":"admin"`) {
		t.Errorf("GET group does not mark the pending mapping: %s", rec.Body)
	}
	approve(t, f, id, "token-a-owner")
	if rec := f.scim(t, http.MethodGet, "/scim/v2/Groups/"+gid, token, nil); strings.Contains(rec.Body.String(), "pendingRole") {
		t.Errorf("an approved mapping is still marked pending: %s", rec.Body)
	}
	if f.userIn(t, "analyst@alpha.example").Role != "admin" {
		t.Fatal("after approval the group's member is not an admin")
	}
	if f.countAudit(t, "scim.group.role") != 1 || f.countAudit(t, "scim.user.role") < 1 {
		t.Error("the approved mapping or the member it promoted was not audited")
	}

	// A person added to the (now Admin) group later is held on their own.
	add := map[string]any{"Operations": []map[string]any{{"op": "add", "path": "members",
		"value": []map[string]any{{"value": auditor.ID.String()}}}}}
	if rec := f.scim(t, http.MethodPatch, "/scim/v2/Groups/"+gid, token, add); rec.Code != http.StatusOK {
		t.Fatalf("add member = %d %s", rec.Code, rec.Body)
	}
	if r := f.userIn(t, "auditor@alpha.example").Role; r != "analyst" {
		t.Fatalf("the new member's role = %q, want analyst until approved", r)
	}
	if n := f.pendingGrants(t, "user.role"); n != 1 {
		t.Fatalf("pending member grants = %d, want 1", n)
	}
	if pr, _ := f.memberRow(t, "auditor@alpha.example")["pending_role"].(map[string]any); pr["via"] != "scim" {
		t.Errorf("members row = %v", pr)
	}
}

func TestASCIMGroupAdminMappingAppliesWhenTheSettingIsOff(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 365)
	analyst := f.userIn(t, "analyst@alpha.example")
	rec := f.scim(t, http.MethodPost, "/scim/v2/Groups", token, scimRoleGroup("DLP Admins", "admin", analyst.ID.String()))
	if rec.Code != http.StatusCreated || f.userIn(t, "analyst@alpha.example").Role != "admin" {
		t.Fatalf("off: group = %d, member role %q", rec.Code, f.userIn(t, "analyst@alpha.example").Role)
	}
	if d := f.lastAuditDetail(t, "scim.user.role"); d["to"] != "admin" || d["email"] != "analyst@alpha.example" {
		t.Errorf("off: the promotion was not audited: %v", d)
	}
	if n := f.pendingGrants(t, "scim.group_role") + f.pendingGrants(t, "user.role"); n != 0 {
		t.Fatalf("off: %d requests filed", n)
	}
}

func TestHeldConfigurationIsReachableOnlyThroughAnApproval(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/v1/auth/oidc/default-role"},
		{http.MethodPut, "/api/v1/auth/saml/roles"},
		{http.MethodPost, "/api/v1/api-keys/account"},
		{http.MethodPut, "/scim/v2/Groups/" + uuid.NewString() + "/role"},
	} {
		rec := f.sendJSON(t, tc.method, tc.path, "token-a", map[string]any{"default_role": "admin", "role": "admin", "name": "x"})
		if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
			t.Errorf("%s %s = %d, want it unreachable outside an approval", tc.method, tc.path, rec.Code)
		}
	}
	if cfg, err := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); err == nil && cfg.DefaultRole == "admin" {
		t.Fatal("the default role changed without an approval")
	}
}

func TestAMembersPageGrantShowsAsWaiting(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	if rec := f.sendJSON(t, http.MethodPatch, "/api/v1/users/"+az.ids["deployer"].String(), "token-a",
		map[string]any{"role": "admin"}); rec.Code != http.StatusAccepted {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body)
	}
	pr, _ := f.memberRow(t, "deployer@alpha.example")["pending_role"].(map[string]any)
	if pr["role"] != "admin" || pr["via"] != nil || pr["approval_id"] == "" {
		t.Fatalf("pending_role = %v, want an Admin grant from the console", pr)
	}
	if f.memberRow(t, "approver@alpha.example")["pending_role"] != nil {
		t.Fatal("someone with nothing waiting shows a pending role")
	}
	// Tenant B's members list shows nothing of it.
	if strings.Contains(f.do(t, http.MethodGet, "/api/v1/users", "token-b").Body.String(), "pending_role") {
		t.Fatal("tenant B sees tenant A's waiting grant")
	}
}
