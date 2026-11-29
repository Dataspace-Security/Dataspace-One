package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// GET /api/v1/license. A database of its own, because seats are counted across
// every tenant and the shared fixture's devices belong to other tests.

type licenseFixture struct {
	server *api.Server
	env    *storetest.Env
}

func newLicenseFixture(t *testing.T, seats int, at time.Time) *licenseFixture {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "apilicense")
	ctx := context.Background()

	deployment, err := env.DB.EstablishDeployment(ctx, at)
	if err != nil {
		t.Fatalf("establish deployment: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	token, err := license.Sign(priv, license.License{
		ID: "DS-API-TEST", Customer: "Alpha Bank Ltd", Edition: "private",
		IssuedAt: start, NotBefore: start, ExpiresAt: start.AddDate(1, 0, 0),
		MaxDevices: seats, Note: "renewal due with the annual review",
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	svc, err := licensing.Load(env.DB, licensing.Options{
		Token: token, PublicKey: pub, Deployment: deployment,
		Now: func() time.Time { return at },
	})
	if err != nil {
		t.Fatalf("load licence: %v", err)
	}

	tenant := env.NewTenant(t, "alpha-bank")
	user := newUser(t, env, tenant.ID, "admin@alpha.example", "admin")
	auditor := newUser(t, env, tenant.ID, "auditor@alpha.example", "auditor")

	return &licenseFixture{
		env: env,
		server: api.New(env.DB, api.Options{
			Auth: stubVerifier{
				"token-admin":   {UserID: user.ID, TenantID: tenant.ID, Email: user.Email, Role: "admin"},
				"token-auditor": {UserID: auditor.ID, TenantID: tenant.ID, Email: auditor.Email, Role: "auditor"},
			},
			Licensing: svc,
			Log:       slog.New(slog.DiscardHandler),
		}),
	}
}

func (f *licenseFixture) get(t *testing.T, token string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/license", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		return rec, nil
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return rec, body
}

func TestTheLicenceEndpointReportsSeatsAndTerm(t *testing.T) {
	f := newLicenseFixture(t, 5, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	tenant := f.env.NewTenant(t, "beta-nbfc")
	if _, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "h", OS: "windows",
	}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	_, body := f.get(t, "token-admin")
	if body["licensed"] != true {
		t.Fatalf("licensed = %v", body["licensed"])
	}
	if body["seats_max"] != float64(5) {
		t.Fatalf("seats_max = %v, want 5", body["seats_max"])
	}
	// Counted across tenants, including the one the caller does not belong to.
	// The number is a property of the installation, and an operator whose console
	// said "1 of 5" while the fleet held six would be misled at exactly the wrong
	// moment.
	if body["seats_used"] != float64(1) {
		t.Fatalf("seats_used = %v, want 1", body["seats_used"])
	}
	if body["status"] != string(license.StatusValid) {
		t.Fatalf("status = %v", body["status"])
	}
	if body["customer"] != "Alpha Bank Ltd" {
		t.Fatalf("customer = %v", body["customer"])
	}
}

// Auditors read everything and change nothing, and seat usage is exactly the
// kind of fact a compliance officer is asked for. Not admin-only.
func TestAnAuditorMayReadTheLicence(t *testing.T) {
	f := newLicenseFixture(t, 5, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	rec, body := f.get(t, "token-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor got %d", rec.Code)
	}
	if body["licensed"] != true {
		t.Fatal("auditor sees no licence")
	}
}

func TestTheLicenceEndpointNeedsAuthentication(t *testing.T) {
	f := newLicenseFixture(t, 5, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if rec, _ := f.get(t, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated got %d, want 401", rec.Code)
	}
}

// An unlicensed deployment answers rather than 404s. The console has to render
// something either way, and "there is no licence here" is a different fact from
// "this server has no such endpoint" -- the second would have the console
// treating an old server and an unlicensed one identically.
func TestAnUnlicensedDeploymentAnswersRatherThanFailing(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "gamma-bank")
	user := newUser(t, env, tenant.ID, "admin@gamma.example", "admin")

	srv := api.New(env.DB, api.Options{
		Auth: stubVerifier{
			"tok": {UserID: user.ID, TenantID: tenant.ID, Email: user.Email, Role: "admin"},
		},
		Log: slog.New(slog.DiscardHandler),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/license", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unlicensed deployment returned %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["licensed"] != false {
		t.Fatalf("licensed = %v, want false", body["licensed"])
	}
	// No -environment: no environment in the answer, so the console shows no
	// chip rather than a guess.
	if _, ok := body["environment"]; ok {
		t.Fatalf("environment = %v, want it omitted", body["environment"])
	}
}

// The environment is what the operator said with -environment, reported
// alongside the licence for the console's top-bar chip, licensed or not.
func TestTheLicenceEndpointReportsTheStatedEnvironment(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "delta-bank")
	user := newUser(t, env, tenant.ID, "admin@delta.example", "admin")

	srv := api.New(env.DB, api.Options{
		Auth: stubVerifier{
			"tok": {UserID: user.ID, TenantID: tenant.ID, Email: user.Email, Role: "admin"},
		},
		Environment: "staging",
		Log:         slog.New(slog.DiscardHandler),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/license", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["environment"] != "staging" {
		t.Fatalf("environment = %v, want staging", body["environment"])
	}
	if body["licensed"] != false {
		t.Fatalf("licensed = %v, want false", body["licensed"])
	}
}

func TestValidEnvironment(t *testing.T) {
	for _, v := range []string{"", "production", "staging", "development", "local", "test"} {
		if err := api.ValidEnvironment(v); err != nil {
			t.Errorf("%q: %v, want accepted", v, err)
		}
	}
	// A typo or a free-form name fails at start-up rather than showing on
	// every page.
	for _, v := range []string{"prod", "Production", "staging ", "qa"} {
		if err := api.ValidEnvironment(v); err == nil {
			t.Errorf("%q accepted, want refused", v)
		}
	}
}

// The grace window is the whole reason expiry is not a cliff, and the console
// can only say "enrollment stops on the 14th" if the API tells it when.
func TestAnExpiredLicenceReportsWhenEnrollmentStops(t *testing.T) {
	expiry := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f := newLicenseFixture(t, 5, expiry.Add(48*time.Hour))

	_, body := f.get(t, "token-admin")
	if body["status"] != string(license.StatusExpired) {
		t.Fatalf("status = %v, want expired", body["status"])
	}
	if body["in_grace"] != true {
		t.Fatalf("in_grace = %v, want true", body["in_grace"])
	}
	ends, err := time.Parse(time.RFC3339, body["grace_ends_at"].(string))
	if err != nil {
		t.Fatalf("grace_ends_at: %v", err)
	}
	if !ends.Equal(expiry.Add(licensing.Grace)) {
		t.Fatalf("grace_ends_at = %s, want %s", ends, expiry.Add(licensing.Grace))
	}
}

// The endpoint hands out seat counts and a customer name. Neither is a secret
// inside the deployment, but the deployment id is what a licence is bound to, so
// it is worth an explicit check that nothing sealed leaks alongside it.
func TestTheLicenceEndpointRevealsNoKeyMaterial(t *testing.T) {
	f := newLicenseFixture(t, 5, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	rec, _ := f.get(t, "token-admin")
	for _, forbidden := range []string{"signature", "token", "dslic", "private"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("response contains %q: %s", forbidden, rec.Body.String())
		}
	}
}

func newUser(t *testing.T, env *storetest.Env, tenantID uuid.UUID, email, role string) store.User {
	t.Helper()
	u, err := env.DB.CreateUser(context.Background(), store.User{
		TenantID: tenantID, Email: email, Role: role,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", email, err)
	}
	return u
}
