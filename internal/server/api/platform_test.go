package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/google/uuid"
)

// The superadmin plane. The guard is the same one the account operations
// prove (TestPlatformOperationsNeedTheToken): unconfigured -> 503, absent or
// wrong token -> 401, a tenant session is not a platform credential. These
// tests add the plane's own surface -- catalogue CRUD, entitlement grant/
// revoke reflected in the account features map, the kill switch, and that
// every success lands on the platform_audit chain and none in a tenant chain.

const platformSecret = "platform-secret-for-tests"

// platformFixture is an uncached fixture with the platform token configured,
// so a grant made through the plane is seen by the next GET /api/v1/account.
func platformFixture(t *testing.T) *fixture {
	t.Helper()
	f := uncachedFixture(t, func(o *api.Options) { o.PlatformAdminToken = platformSecret })
	// platform_audit is one deployment-wide, append-only chain: other tests
	// in the package, and earlier runs on the same database, leave rows in
	// it. Count only what this test writes.
	var seq int64
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select coalesce(max(seq), 0) from platform_audit`).Scan(&seq); err != nil {
		t.Fatalf("platform_audit baseline: %v", err)
	}
	platformBaseline.Store(f, seq)
	return f
}

// platformBaseline is the highest platform_audit seq when each platform
// fixture was made.
var platformBaseline sync.Map

func (f *fixture) countPlatformAudit(t *testing.T, action string) int {
	t.Helper()
	since, _ := platformBaseline.Load(f)
	base, _ := since.(int64)
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from platform_audit where action = $1 and seq > $2`, action, base).Scan(&n); err != nil {
		t.Fatalf("count platform_audit rows: %v", err)
	}
	return n
}

func TestPlatformPlaneNeedsTheToken(t *testing.T) {
	f := platformFixture(t)

	// Unconfigured deployment answers 503 even with a token header.
	unconfigured := newFixture(t)
	rec := unconfigured.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "", nil,
		map[string]string{"X-Platform-Token": "anything"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unconfigured features = %d, want 503", rec.Code)
	}

	// Absent token -> 401.
	rec = f.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", rec.Code)
	}
	// Wrong token -> 401.
	rec = f.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "", nil,
		map[string]string{"X-Platform-Token": "wrong"})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", rec.Code)
	}
	// A tenant admin's own bearer is not a platform credential.
	rec = f.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "token-a", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant admin = %d, want 401", rec.Code)
	}
}

func TestPlatformCatalogueCRUD(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}

	// The seed catalogue (migration 0069) is readable.
	rec := f.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("list features = %d (%s)", rec.Code, rec.Body)
	}

	// Upsert a DLP feature's price.
	rec = f.accountJSON(t, http.MethodPut, "/api/v1/platform/features/dlp/siem", "",
		map[string]any{"price_paise": 4200, "is_default": false}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("put feature = %d (%s)", rec.Code, rec.Body)
	}
	if f.countPlatformAudit(t, "platform.feature.upsert") != 1 {
		t.Error("catalogue upsert not recorded on the platform chain")
	}

	// A bad product is a 400, not a 500.
	rec = f.accountJSON(t, http.MethodPut, "/api/v1/platform/features/nope/x", "",
		map[string]any{"price_paise": 1}, with)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad product = %d, want 400", rec.Code)
	}

	// Delete it.
	rec = f.accountJSON(t, http.MethodDelete, "/api/v1/platform/features/dlp/siem", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete feature = %d (%s)", rec.Code, rec.Body)
	}
	if f.countPlatformAudit(t, "platform.feature.delete") != 1 {
		t.Error("catalogue delete not recorded on the platform chain")
	}
}

func TestPlatformEntitlementGrantReflectsInAccount(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}
	ctx := context.Background()

	// Put tenant A on starter: none of the five gated features is allowed.
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "starter", nil); err != nil {
		t.Fatal(err)
	}
	// The grant is reflected in the per-product entitlement view, not the
	// plan-based features map, which account.go keeps plan-gated on purpose.
	rec := f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountProductFeatures(t, rec, "dlp")["siem"]; feat != false {
		t.Fatalf("precondition: starter should not have siem, got %v", feat)
	}

	// Grant SIEM through the plane. The account's dlp entitlement view reflects it.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/entitlements/grant", "",
		map[string]any{"tenant": f.tenantA.Slug, "product": "dlp", "feature": "siem"}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant = %d (%s)", rec.Code, rec.Body)
	}
	if f.countPlatformAudit(t, "platform.entitlement.grant") != 1 {
		t.Error("grant not recorded on the platform chain")
	}
	if f.countAudit(t, "platform.entitlement.grant") != 0 {
		t.Error("a platform act leaked into tenant A's own audit chain")
	}

	rec = f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountProductFeatures(t, rec, "dlp")["siem"]; feat != true {
		t.Errorf("siem not on after grant: %v", feat)
	}

	// Revoke it again.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/entitlements/revoke", "",
		map[string]any{"tenant": f.tenantA.Slug, "product": "dlp", "feature": "siem"}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d (%s)", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountProductFeatures(t, rec, "dlp")["siem"]; feat != false {
		t.Errorf("siem still on after revoke: %v", feat)
	}

	// A default or unknown feature is refused.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/entitlements/grant", "",
		map[string]any{"tenant": f.tenantA.Slug, "product": "dlp", "feature": "core"}, with)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("granting a default = %d, want 400", rec.Code)
	}
	// An unknown tenant is a 404.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/entitlements/grant", "",
		map[string]any{"tenant": "no-such", "product": "dlp", "feature": "siem"}, with)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown tenant = %d, want 404", rec.Code)
	}
}

func TestPlatformKillSwitchForcesFeatureOff(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}
	ctx := context.Background()

	// Team plan has all five gated features on by plan.
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "team", nil); err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountFeatures(t, rec)["siem"]; feat != true {
		t.Fatalf("precondition: team should have siem, got %v", feat)
	}

	// Kill SIEM across the deployment: the account map reads it off.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/kill-switch", "",
		map[string]any{"product": "dlp", "feature": "siem", "reason": "incident"}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("set kill switch = %d (%s)", rec.Code, rec.Body)
	}
	if f.countPlatformAudit(t, "platform.kill_switch.set") != 1 {
		t.Error("kill switch set not recorded on the platform chain")
	}
	rec = f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountFeatures(t, rec)["siem"]; feat != false {
		t.Errorf("siem on even though it is killed: %v", feat)
	}

	// Lift it: SIEM comes back.
	rec = f.accountJSON(t, http.MethodDelete, "/api/v1/platform/kill-switch", "",
		map[string]any{"product": "dlp", "feature": "siem"}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear kill switch = %d (%s)", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/account", "token-a")
	if feat := accountFeatures(t, rec)["siem"]; feat != true {
		t.Errorf("siem still off after the kill switch was lifted: %v", feat)
	}
}

func TestPlatformCreateTenant(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}

	// A slug of its own: the database may be shared with earlier runs.
	slug := "gamma-" + strings.ToLower(strings.ReplaceAll(uuid.NewString()[:8], "-", ""))
	rec := f.accountJSON(t, http.MethodPost, "/api/v1/platform/tenants", "",
		map[string]any{"slug": slug, "name": "Gamma Corp"}, with)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create tenant = %d (%s)", rec.Code, rec.Body)
	}
	// The same slug again is a conflict, not a server error.
	if again := f.accountJSON(t, http.MethodPost, "/api/v1/platform/tenants", "",
		map[string]any{"slug": slug, "name": "Gamma Again"}, with); again.Code != http.StatusConflict {
		t.Errorf("duplicate slug = %d (%s), want 409", again.Code, again.Body)
	}
	if body := decode(t, rec.Body); body["slug"] != slug {
		t.Errorf("create response = %v", body)
	}
	if f.countPlatformAudit(t, "platform.tenant.create") != 1 {
		t.Error("tenant create not recorded on the platform chain")
	}

	// A missing slug is a 400.
	rec = f.accountJSON(t, http.MethodPost, "/api/v1/platform/tenants", "",
		map[string]any{"name": "No Slug"}, with)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing slug = %d, want 400", rec.Code)
	}
}

func TestPlatformResidencyPinAndCostRead(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}

	// Put tenant A on a priced plan so the cost read has a paid row, then
	// pin it to a data region through the plane.
	if err := f.env.DB.SetTenantPlan(t.Context(), f.tenantA.ID, "team", nil); err != nil {
		t.Fatalf("set team plan: %v", err)
	}
	rec := f.accountJSON(t, http.MethodPut, "/api/v1/platform/residency", "",
		map[string]any{"tenant": f.tenantA.Slug, "region": "eu-central-1"}, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("set residency = %d (%s)", rec.Code, rec.Body)
	}
	if f.countPlatformAudit(t, "platform.residency.set") != 1 {
		t.Error("residency set not recorded on the platform chain")
	}

	// The operator's read side lists the pin.
	rec = f.accountJSON(t, http.MethodGet, "/api/v1/platform/residency", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("list residency = %d (%s)", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	found := false
	for _, row := range body["tenants"].([]any) {
		if m, _ := row.(map[string]any); m["data_residency"] == "eu-central-1" {
			found = true
		}
	}
	if !found {
		t.Errorf("residency list has no row pinned to eu-central-1: %v", body)
	}

	// A label the router could never serve is a 400, and the act did not
	// take effect: the audit row is still just the one that set the pin.
	rec = f.accountJSON(t, http.MethodPut, "/api/v1/platform/residency", "",
		map[string]any{"tenant": f.tenantA.Slug, "region": "not a region label"}, with)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad label = %d, want 400", rec.Code)
	}
	if f.countPlatformAudit(t, "platform.residency.set") != 1 {
		t.Error("a refused label still landed a platform audit row")
	}

	// The cost read answers: tenant A is on team (priced) and pinned, and the
	// dunning distribution is a glance.
	rec = f.accountJSON(t, http.MethodGet, "/api/v1/platform/cost", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("cost = %d (%s)", rec.Code, rec.Body)
	}
	cost := decode(t, rec.Body)
	if cost["mrr_paise"] == nil || cost["dunning"] == nil {
		t.Errorf("cost read missing its fields: %v", cost)
	}
	if f.countPlatformAudit(t, "platform.residency.set") != 1 {
		t.Error("the cost read is a read: it must not add a platform audit row")
	}
}

func TestPlatformAuditIsReadableAndChainIntact(t *testing.T) {
	f := platformFixture(t)
	with := map[string]string{"X-Platform-Token": platformSecret}

	// Make two acts.
	f.accountJSON(t, http.MethodPost, "/api/v1/platform/kill-switch", "",
		map[string]any{"product": "patcher", "feature": "*", "reason": "maintenance"}, with)
	f.accountJSON(t, http.MethodDelete, "/api/v1/platform/kill-switch", "",
		map[string]any{"product": "patcher", "feature": "*"}, with)

	rec := f.accountJSON(t, http.MethodGet, "/api/v1/platform/audit", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("list platform audit = %d (%s)", rec.Code, rec.Body)
	}

	// The chain verifies end to end.
	if _, err := f.env.DB.VerifyPlatformAuditChain(t.Context()); err != nil {
		t.Errorf("platform audit chain does not verify: %v", err)
	}
}

// TestPlatformCatalogueOnPremReadsFromLicence pins review finding 3: a
// licence-governed (on-prem) deployment serves the catalogue from the signed
// dslic2 grant, not the (empty, on a fresh install) feature_prices table. The
// read reports source "licence" and lists the grant's paid features plus the
// product's free defaults; the DB catalogue is never consulted for the read.
func TestPlatformCatalogueOnPremReadsFromLicence(t *testing.T) {
	grant := license.Grant{
		Product:      license.ProductDLP,
		PaidFeatures: []string{"siem", "edm"},
		Seats:        10,
		NotBefore:    time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(24 * time.Hour),
	}
	f := uncachedFixture(t, func(o *api.Options) {
		o.PlatformAdminToken = platformSecret
		o.LicenceGoverned = true
		o.LicenceGrant = grant
	})
	with := map[string]string{"X-Platform-Token": platformSecret}

	rec := f.accountJSON(t, http.MethodGet, "/api/v1/platform/features", "", nil, with)
	if rec.Code != http.StatusOK {
		t.Fatalf("on-prem list features = %d (%s)", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["source"] != "licence" {
		t.Errorf("on-prem catalogue source = %v, want \"licence\"", body["source"])
	}
	rows, ok := body["features"].([]any)
	if !ok || len(rows) == 0 {
		t.Fatalf("on-prem catalogue has no rows (should be grant-derived): %v", body["features"])
	}
	// The grant's paid features must be present; a fresh DB catalogue would be
	// empty, so finding them proves the read came from the grant.
	paid := map[string]bool{}
	for _, r := range rows {
		m, _ := r.(map[string]any)
		if isDefault, _ := m["is_default"].(bool); !isDefault {
			if name, _ := m["feature"].(string); name != "" {
				paid[name] = true
			}
		}
	}
	for _, want := range []string{"siem", "edm"} {
		if !paid[want] {
			t.Errorf("on-prem catalogue missing granted paid feature %q", want)
		}
	}

	// On-prem catalogue WRITES stay refused with 409.
	rec = f.accountJSON(t, http.MethodPut, "/api/v1/platform/features/dlp/siem", "",
		map[string]any{"price_paise": 4200}, with)
	if rec.Code != http.StatusConflict {
		t.Errorf("on-prem catalogue write = %d, want 409", rec.Code)
	}
}

// accountFeatures pulls the features map out of a GET /api/v1/account response
// as a plain map[string]bool keyed by feature name.
func accountFeatures(t *testing.T, rec *httptest.ResponseRecorder) map[string]bool {
	t.Helper()
	body := decode(t, rec.Body)
	raw, ok := body["features"].(map[string]any)
	if !ok {
		t.Fatalf("no features map in account response: %v", body)
	}
	out := make(map[string]bool, len(raw))
	for k, v := range raw {
		b, _ := v.(bool)
		out[k] = b
	}
	return out
}

// accountProductFeatures pulls one product's view out of the response's
// products map -- the per-product entitlement authority account.go resolves
// through the licence grant on-prem and tenant_entitlements in SaaS -- as a
// plain map[string]bool keyed by feature name.
func accountProductFeatures(t *testing.T, rec *httptest.ResponseRecorder, product string) map[string]bool {
	t.Helper()
	body := decode(t, rec.Body)
	prods, ok := body["products"].(map[string]any)
	if !ok {
		t.Fatalf("no products map in account response: %v", body)
	}
	raw, ok := prods[product].(map[string]any)
	if !ok {
		t.Fatalf("no %q product view in account response: %v", product, body)
	}
	out := make(map[string]bool, len(raw))
	for k, v := range raw {
		b, _ := v.(bool)
		out[k] = b
	}
	return out
}
