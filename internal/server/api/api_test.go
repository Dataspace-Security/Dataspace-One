package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"github.com/google/uuid"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/dataset"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	fingerprintsvc "github.com/dataspace-security/dssone/internal/server/fingerprint"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// stubVerifier stands in for the IdP. Tokens map to principals; anything else is
// rejected, exactly as a real verifier would.
type stubVerifier map[string]tenancy.Principal

func (s stubVerifier) Verify(_ context.Context, token string) (tenancy.Principal, error) {
	p, ok := s[token]
	if !ok {
		return tenancy.Principal{}, tenancy.ErrNoPrincipal
	}
	return p, nil
}

// stubMailer stands in for an SMTP relay: it records what would have been
// sent instead of putting anything on a real network, the same reason
// stubVerifier stands in for the IdP.
type stubMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	To, Subject, Body string
}

func (m *stubMailer) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{To: to, Subject: subject, Body: body})
	return nil
}

func (m *stubMailer) last() (sentMail, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 {
		return sentMail{}, false
	}
	return m.sent[len(m.sent)-1], true
}

func (m *stubMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

type fixture struct {
	server  *api.Server
	env     *storetest.Env
	tenantA store.Tenant
	tenantB store.Tenant
	sealer  pki.Sealer
	cmds    *commands.Service
	mailer  *stubMailer
	// ssoStepUpSession caches the owner's step-up-proven console session so a
	// test that saves SSO more than once proves the factor only on the first
	// save (a confirmed TOTP enrolment cannot be re-enrolled).
	ssoStepUpSession *http.Cookie
	// ssoTotpSecret / ssoTotpStep are the owner's confirmed TOTP, stashed so a
	// test can prove the same factor on a *different* session (a break-glass
	// session) with /me/mfa/verify rather than re-enrolling.
	ssoTotpSecret []byte
	ssoTotpStep   int64
}

// pinGrantAdminDirect stores role.grant_admin = direct for each tenant.
func pinGrantAdminDirect(t *testing.T, env *storetest.Env, tenants ...uuid.UUID) {
	t.Helper()
	for _, id := range tenants {
		if _, err := env.AdminConn(t).Exec(context.Background(), `
			insert into change_approval_settings (tenant_id, action, mode)
			values ($1, $2, 'direct')
			on conflict (tenant_id, action) do update set mode = 'direct'`,
			id, store.ChangeActionRoleGrantAdmin); err != nil {
			t.Fatalf("pin role.grant_admin direct: %v", err)
		}
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, nil)
}

// newFixtureWithOptions is newFixture with a hook to customise api.Options
// before the server is built -- for a test that needs something the default
// fixture cannot give it, such as a ticketing or SIEM destination whose
// webhook is a loopback httptest server, which the default ReachPublic
// policy refuses by design.
func newFixtureWithOptions(t *testing.T, customize func(*api.Options)) *fixture {
	t.Helper()
	return newFixtureWithEnvOptions(t, func(_ *storetest.Env, o *api.Options) {
		if customize != nil {
			customize(o)
		}
	})
}

// newFixtureWithEnvOptions is newFixtureWithOptions for a hook that needs
// the database too -- an OIDC service built on it, say.
func newFixtureWithEnvOptions(t *testing.T, customize func(*storetest.Env, *api.Options)) *fixture {
	t.Helper()
	env := storetest.Start(t)
	ctx := context.Background()

	a := env.NewTenant(t, "alpha-bank")
	b := env.NewTenant(t, "beta-nbfc")

	userA, err := env.DB.CreateUser(ctx, store.User{
		TenantID: a.ID, Email: "admin@alpha.example", Role: "admin",
	})
	if err != nil {
		t.Fatalf("create user A: %v", err)
	}
	analystA, err := env.DB.CreateUser(ctx, store.User{
		TenantID: a.ID, Email: "analyst@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create analyst A: %v", err)
	}
	// The evidence grant is deliberately separate from the role: triaging an
	// incident and reading masked fragments of the data that caused it are
	// different permissions, and a privacy reviewer asks who holds the second.
	evidenceA, err := env.DB.CreateUser(ctx, store.User{
		TenantID: a.ID, Email: "evidence@alpha.example", Role: "analyst",
		MayViewEvidence: true,
	})
	if err != nil {
		t.Fatalf("create evidence-grant user A: %v", err)
	}
	auditorA, err := env.DB.CreateUser(ctx, store.User{
		TenantID: a.ID, Email: "auditor@alpha.example", Role: "auditor",
	})
	if err != nil {
		t.Fatalf("create auditor A: %v", err)
	}
	userB, err := env.DB.CreateUser(ctx, store.User{
		TenantID: b.ID, Email: "admin@beta.example", Role: "admin",
	})
	if err != nil {
		t.Fatalf("create user B: %v", err)
	}

	// role.grant_admin is two-person by default since round 4
	// (store.DefaultChangeMode). These tenants pin it to direct, as the
	// tests written before that assume; a test about the gate turns it on
	// (setChangeMode), and the default itself is tested on a tenant with no
	// setting (TestTheOwnerAdminGateIsOnByDefault).
	pinGrantAdminDirect(t, env, a.ID, b.ID)

	for _, seed := range []struct {
		tenant store.Tenant
		name   string
	}{{a, "alpha"}, {b, "beta"}} {
		if _, err := env.DB.EnrollDevice(ctx, store.Device{
			TenantID: seed.tenant.ID, MachineID: seed.name + "-1",
			Hostname: seed.name + "-laptop", OS: "windows",
		}); err != nil {
			t.Fatalf("enroll device for %s: %v", seed.name, err)
		}
	}

	verifier := stubVerifier{
		"token-a":         {UserID: userA.ID, TenantID: a.ID, Email: userA.Email, Role: "admin"},
		"token-a-analyst": {UserID: analystA.ID, TenantID: a.ID, Email: analystA.Email, Role: "analyst"},
		"token-a-evidence": {UserID: evidenceA.ID, TenantID: a.ID, Email: evidenceA.Email,
			Role: "analyst", MayViewEvidence: true},
		"token-a-auditor": {UserID: auditorA.ID, TenantID: a.ID, Email: auditorA.Email, Role: "auditor"},
		"token-b":         {UserID: userB.ID, TenantID: b.ID, Email: userB.Email, Role: "admin"},
	}

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	enroll := enrollment.New(env.DB, sealer, time.Now, metrics.New())
	datasets := dataset.New(env.DB, sealer, time.Now)
	fingerprints := fingerprintsvc.New(env.DB, sealer, time.Now)
	bundles := bundle.New(env.DB, sealer, time.Now).WithDatasets(datasets).WithFingerprints(fingerprints)
	cmds := commands.New(env.DB, time.Now)
	mail := &stubMailer{}

	opts := api.Options{
		Auth:            verifier,
		Enrollment:      enroll,
		Bundles:         bundles,
		Rollouts:        rollout.New(env.DB, nil),
		Commands:        cmds,
		Datasets:        datasets,
		Fingerprints:    fingerprints,
		Sealer:          sealer,
		Mailer:          mail,
		DevTokenEnabled: true,
		AgentURL:        testAgentURL,
		InstallerURL:    testInstallerURL,
		// The built-in detector set, as cmd/dssone-server reports it when no
		// content pack is loaded, so a policy naming any other id is refused.
		Content: api.ContentInfo{Detectors: detection.Default().IDs(), ConfidenceCeilings: detection.Default().ConfidenceCeilings()},
		// ReachPrivate so a webhook test can receive on a loopback httptest
		// server; the public-reach refusals are covered in the webhooks
		// package's own tests. Independent of SIEMReach, which stays public
		// here for the reason siem_test.go gives.
		Webhooks: webhooks.New(env.DB, sealer, siem.ReachPrivate, "https://console.example", nil),
		Log:      slog.New(slog.DiscardHandler),
		// httptest.NewRequest's peer is always 192.0.2.1. Trusting it is
		// what lets a test name its source in X-Forwarded-For, which the
		// per-source throttles' tests rely on for isolation from each
		// other; the rule itself is covered by clientip_test.go.
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	if customize != nil {
		customize(env, &opts)
	}

	return &fixture{
		server:  api.New(env.DB, opts),
		env:     env,
		tenantA: a,
		tenantB: b,
		sealer:  sealer,
		cmds:    cmds,
		mailer:  mail,
	}
}

func (f *fixture) do(t *testing.T, method, target, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, r io.Reader) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.NewDecoder(r).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return body
}

// --- Authentication -------------------------------------------------------

func TestUnauthenticatedRequestsAreRejected(t *testing.T) {
	f := newFixture(t)

	for _, path := range []string{
		"/api/v1/tenant", "/api/v1/users", "/api/v1/devices",
		"/api/v1/policies", "/api/v1/audit/verify", "/api/v1/enrollment-tokens",
	} {
		if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a token = %d, want 401", path, rec.Code)
		}
	}
}

func TestUnknownTokenIsRejected(t *testing.T) {
	f := newFixture(t)

	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", "not-a-real-token"); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestMalformedAuthorizationHeaderIsRejected(t *testing.T) {
	f := newFixture(t)

	for _, header := range []string{"token-a", "Basic token-a", "Bearer", "Bearer "} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenant", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q = %d, want 401", header, rec.Code)
		}
	}
}

func TestHealthEndpointsNeedNoAuth(t *testing.T) {
	f := newFixture(t)

	for _, path := range []string{"/healthz", "/readyz"} {
		if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
	}
}

// --- The tenant comes from the principal, and nowhere else ----------------

// TestTenantCannotBeInfluencedByRequestInput is the API-level statement of the
// isolation guarantee. Every plausible way a caller might try to name a tenant
// is present here; none of them may change the answer.
func TestTenantCannotBeInfluencedByRequestInput(t *testing.T) {
	f := newFixture(t)
	want := f.tenantA.ID.String()

	attempts := []struct {
		name   string
		target string
		header [2]string
	}{
		{"clean request", "/api/v1/tenant", [2]string{}},
		{"tenant_id query parameter", "/api/v1/tenant?tenant_id=" + f.tenantB.ID.String(), [2]string{}},
		{"tenant query parameter", "/api/v1/tenant?tenant=" + f.tenantB.Slug, [2]string{}},
		{"X-Tenant-Id header", "/api/v1/tenant", [2]string{"X-Tenant-Id", f.tenantB.ID.String()}},
		{"X-Tenant-Slug header", "/api/v1/tenant", [2]string{"X-Tenant-Slug", f.tenantB.Slug}},
	}

	for _, a := range attempts {
		t.Run(a.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, a.target, nil)
			req.Header.Set("Authorization", "Bearer token-a")
			if a.header[0] != "" {
				req.Header.Set(a.header[0], a.header[1])
			}
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := decode(t, rec.Body)["id"]; got != want {
				t.Errorf("tenant = %v, want %v — request input changed the tenant", got, want)
			}
		})
	}
}

func TestListsAreScopedToThePrincipalsTenant(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	devices, _ := decode(t, rec.Body)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("got %d devices, want 1 — tenant B's device must not appear", len(devices))
	}
	first, _ := devices[0].(map[string]any)
	if first["TenantID"] != f.tenantA.ID.String() {
		t.Errorf("device belongs to tenant %v, want %v", first["TenantID"], f.tenantA.ID)
	}
}

func TestDifferentPrincipalsSeeDifferentTenants(t *testing.T) {
	f := newFixture(t)

	for token, want := range map[string]string{
		"token-a": f.tenantA.ID.String(),
		"token-b": f.tenantB.ID.String(),
	} {
		rec := f.do(t, http.MethodGet, "/api/v1/tenant", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", token, rec.Code)
		}
		if got := decode(t, rec.Body)["id"]; got != want {
			t.Errorf("%s saw tenant %v, want %v", token, got, want)
		}
	}
}

// --- Authorisation --------------------------------------------------------

func TestAuditVerificationRequiresPrivilege(t *testing.T) {
	f := newFixture(t)

	if rec := f.do(t, http.MethodGet, "/api/v1/audit/verify", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst got %d, want 403", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/audit/verify", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("admin got %d, want 200", rec.Code)
	}
}

// --- Enrollment tokens ----------------------------------------------------

func (f *fixture) postJSON(t *testing.T, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestCreateEnrollmentTokenReturnsThePlaintextOnce(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "laptop rollout", "max_uses": 50, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", rec.Code, rec.Body)
	}

	created := decode(t, rec.Body)
	plaintext, _ := created["token"].(string)
	if plaintext == "" {
		t.Fatal("no token in the creation response")
	}

	// Listing must never expose it again — the hash is all that was stored.
	rec = f.do(t, http.MethodGet, "/api/v1/enrollment-tokens", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); bytes.Contains([]byte(body), []byte(plaintext)) {
		t.Error("the token listing contains the token value")
	}
}

func TestCreateEnrollmentTokenRequiresAdmin(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a-analyst", map[string]any{
		"label": "sneaky", "expires_in_days": 7,
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("analyst got %d, want 403 — minting a token adds endpoints to the tenant", rec.Code)
	}
}

func TestEnrollmentTokenLifetimeIsCapped(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "forever", "expires_in_days": 3650,
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for a ten-year token", rec.Code)
	}
}

func TestEnrollmentTokensAreTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "tenant a", "expires_in_days": 7,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create for tenant A: %d", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/enrollment-tokens", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	tokens, _ := decode(t, rec.Body)["tokens"].([]any)
	if len(tokens) != 0 {
		t.Errorf("tenant B sees %d of tenant A's enrollment tokens", len(tokens))
	}
}

func TestRevokeEnrollmentToken(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "rollout", "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d", rec.Code)
	}
	id, _ := decode(t, rec.Body)["id"].(string)

	if rec := f.do(t, http.MethodDelete, "/api/v1/enrollment-tokens/"+id, "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", rec.Code)
	}

	// Another tenant's admin cannot revoke it, and gets a 404 rather than a
	// signal that the id exists somewhere.
	if rec := f.do(t, http.MethodDelete, "/api/v1/enrollment-tokens/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke = %d, want 404", rec.Code)
	}
}

// --- Plumbing -------------------------------------------------------------

func TestResponsesCarryARequestID(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/healthz", "")
	if rec.Header().Get("X-Request-Id") == "" {
		t.Error("no X-Request-Id on the response; failures will not be traceable")
	}

	// A caller-supplied id is echoed so a request can be followed across
	// services.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-Id", "caller-supplied")
	rec = httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Request-Id"); got != "caller-supplied" {
		t.Errorf("X-Request-Id = %q, want the caller's value", got)
	}
}

func TestErrorResponsesDoNotLeakInternals(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/tenant", "wrong-token")
	body := decode(t, rec.Body)

	// "invalid credentials" for both unknown tokens and disabled users: telling
	// the caller which one it was turns the endpoint into a probing oracle.
	if body["error"] != "invalid credentials" {
		t.Errorf("error = %v, want a generic message", body["error"])
	}
}
