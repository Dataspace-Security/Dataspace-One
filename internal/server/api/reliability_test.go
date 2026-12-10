package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

const reliabilityPlatformSecret = "platform-secret-for-reliability-tests"

func reliabilityFixture(t *testing.T, singleTenant bool) *fixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
		o.PlatformAdminToken = reliabilityPlatformSecret
		o.SingleTenant = singleTenant
	})
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f
}

func (f *fixture) sendWith(t *testing.T, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) platformFlag(t *testing.T, flag, tenant string, on bool) {
	t.Helper()
	rec := f.sendWith(t, http.MethodPut, "/api/v1/platform/flags/"+flag, "",
		map[string]any{"enabled": on, "tenant": tenant, "note": "test"},
		map[string]string{"X-Platform-Token": reliabilityPlatformSecret})
	if rec.Code != http.StatusOK {
		t.Fatalf("set flag %s = %d %s", flag, rec.Code, rec.Body)
	}
}

// PRD 23: a retried POST with the same Idempotency-Key gets the first
// response back and does not create a second token; the same key with a
// different body is refused; another caller's same key is independent.
func TestIdempotencyKeyReplaysInsteadOfRepeating(t *testing.T) {
	f := newFixture(t)
	label := "idem-" + strings.ReplaceAll(t.Name(), "/", "-")
	body := map[string]any{"label": label, "max_uses": 5, "expires_in_days": 7}
	key := map[string]string{"Idempotency-Key": "retry-1234"}

	first := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a", body, key)
	if first.Code != http.StatusCreated {
		t.Fatalf("first = %d %s", first.Code, first.Body)
	}
	second := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a", body, key)
	if second.Code != http.StatusCreated || second.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry = %d replayed=%q", second.Code, second.Header().Get("Idempotent-Replayed"))
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("replay differs:\n%s\n%s", first.Body, second.Body)
	}
	var n int
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from enrollment_tokens where tenant_id = $1 and label = $2`, f.tenantA.ID, label).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("tokens created = %d, want 1", n)
	}

	changed := map[string]any{"label": label + "-other", "max_uses": 5, "expires_in_days": 7}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a", changed, key); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("same key, different body = %d, want 422", rec.Code)
	}
	// Tenant B's caller with the same key is a different key.
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-b", body, key); rec.Code != http.StatusCreated ||
		rec.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("another caller's key = %d replayed=%q", rec.Code, rec.Header().Get("Idempotent-Replayed"))
	}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a", body,
		map[string]string{"Idempotency-Key": "has space"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid key = %d", rec.Code)
	}
	// A refusal is replayed too: it does not become a success on retry.
	refusedKey := map[string]string{"Idempotency-Key": "analyst-try"}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a-analyst", body, refusedKey); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst = %d", rec.Code)
	}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a-analyst", body, refusedKey); rec.Code != http.StatusForbidden ||
		rec.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("analyst retry = %d replayed=%q", rec.Code, rec.Header().Get("Idempotent-Replayed"))
	}
}

// PRD 23 flags and PRD 47 editions: Unified is dark until the operator turns
// it on for a workspace, and only that workspace sees it.
func TestUnifiedEditionIsDarkLaunchedPerTenant(t *testing.T) {
	f := reliabilityFixture(t, false)
	count := func(token string) int {
		rec := f.do(t, http.MethodGet, "/api/v1/billing/editions", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("editions = %d %s", rec.Code, rec.Body)
		}
		var body struct {
			Editions []struct {
				SKU string `json:"sku"`
			} `json:"editions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return len(body.Editions)
	}
	if count("token-a") != 2 {
		t.Fatal("unified visible before the flag")
	}
	f.platformFlag(t, "unified_edition", f.tenantA.Slug, true)
	if count("token-a") != 3 || count("token-b") != 2 {
		t.Fatal("the flag must turn Unified on for tenant A only")
	}
	rec := f.do(t, http.MethodGet, "/api/v1/flags", "token-a")
	if !strings.Contains(rec.Body.String(), `"unified_edition":true`) {
		t.Fatalf("flags = %s", rec.Body)
	}
	// Unknown flags are refused; the platform plane needs its token.
	if rec := f.sendWith(t, http.MethodPut, "/api/v1/platform/flags/no_such_flag", "", map[string]any{"enabled": true}, map[string]string{"X-Platform-Token": reliabilityPlatformSecret}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown flag = %d", rec.Code)
	}
	if rec := f.sendWith(t, http.MethodPut, "/api/v1/platform/flags/unified_edition", "token-a", map[string]any{"enabled": true}, nil); rec.Code == http.StatusOK {
		t.Fatal("a tenant credential set a platform flag")
	}
	if rec := f.sendWith(t, http.MethodGet, "/api/v1/platform/editions", "", nil, map[string]string{"X-Platform-Token": reliabilityPlatformSecret}); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"vulnerability"`) || !strings.Contains(rec.Body.String(), `"unified"`) {
		t.Fatalf("platform editions = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendWith(t, http.MethodGet, "/api/v1/platform/health/integrations", "", nil, map[string]string{"X-Platform-Token": reliabilityPlatformSecret}); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "circuit_breakers") {
		t.Fatalf("integration health = %d %s", rec.Code, rec.Body)
	}
}

// PRD 46: a support bundle needs the owner, needs consent, is built by the
// job queue, is redacted, and both the consent and the download are audited.
func TestSupportBundleIsConsentedRedactedAndAudited(t *testing.T) {
	f := reliabilityFixture(t, true)
	t.Setenv("DLP_SMTP_PASSWORD", "very-secret-smtp-password")
	t.Setenv("DLP_SMTP_HOST", "smtp.alpha.example")

	sections := []string{"versions", "health", "migrations", "queues", "config", "logs"}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/support-bundles", "token-a", map[string]any{"sections": sections, "consent": true}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("admin (not owner) = %d", rec.Code)
	}
	if rec := f.sendWith(t, http.MethodPost, "/api/v1/support-bundles", "token-a-owner", map[string]any{"sections": sections}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("without consent = %d", rec.Code)
	}
	rec := f.sendWith(t, http.MethodPost, "/api/v1/support-bundles", "token-a-owner",
		map[string]any{"sections": sections, "consent": true, "reason": "ticket 42"}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created store.SupportBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if f.countAudit(t, "support_bundle.consent") != 1 {
		t.Fatal("consent not audited")
	}

	// Not ready until the job runs.
	if rec := f.do(t, http.MethodGet, "/api/v1/support-bundles/"+created.ID.String()+"/download", "token-a-owner"); rec.Code != http.StatusConflict {
		t.Fatalf("download before build = %d", rec.Code)
	}
	for range 3 {
		if _, err := f.server.Jobs().RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	rec = f.do(t, http.MethodGet, "/api/v1/support-bundles/"+created.ID.String()+"/download", "token-a-owner")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("download = %d %s", rec.Code, rec.Body)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, zf := range zr.File {
		r, _ := zf.Open()
		b, _ := io.ReadAll(r)
		r.Close()
		files[zf.Name] = string(b)
	}
	for _, want := range []string{"versions.json", "health.json", "migrations.json", "queues.json", "config.env", "logs.jsonl", "REDACTIONS.txt"} {
		if _, ok := files[want]; !ok {
			t.Errorf("bundle missing %s", want)
		}
	}
	if strings.Contains(files["config.env"], "very-secret-smtp-password") || !strings.Contains(files["config.env"], "DLP_SMTP_HOST=smtp.alpha.example") {
		t.Fatalf("config.env not redacted as expected:\n%s", files["config.env"])
	}
	if f.countAudit(t, "support_bundle.download") != 1 {
		t.Fatal("download not audited")
	}
}

// On the shared service a workspace's bundle cannot include the service's
// configuration or logs.
func TestSupportBundleOnSharedServiceOmitsDeploymentSections(t *testing.T) {
	f := reliabilityFixture(t, false)
	rec := f.sendWith(t, http.MethodPost, "/api/v1/support-bundles", "token-a-owner",
		map[string]any{"sections": []string{"versions", "logs"}, "consent": true}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("logs on the shared service = %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/support-bundles/sections", "token-a-owner")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"name":"logs"`) {
		t.Fatalf("sections = %d %s", rec.Code, rec.Body)
	}
	// The operator can hide the feature for a workspace.
	f.platformFlag(t, "support_bundles", f.tenantA.Slug, false)
	if rec := f.do(t, http.MethodGet, "/api/v1/support-bundles", "token-a-owner"); rec.Code != http.StatusNotFound {
		t.Fatalf("flag off = %d", rec.Code)
	}
}

// PRD 31: deprecated routes still answer and carry Deprecation, Sunset and a
// successor link; the list is public.
func TestDeprecatedRoutesCarrySunsetHeaders(t *testing.T) {
	f := newFixture(t)
	rec := f.sendWith(t, http.MethodPost, "/api/v1/account/suspend", "", map[string]string{"tenant": "x"}, nil)
	if rec.Header().Get("Deprecation") == "" || !strings.Contains(rec.Header().Get("Sunset"), "2027") {
		t.Fatalf("headers = %v", rec.Header())
	}
	if !strings.Contains(strings.Join(rec.Header().Values("Link"), ","), `rel="successor-version"`) {
		t.Fatalf("no successor link: %v", rec.Header().Values("Link"))
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/deprecations", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/api/v1/account/suspend") {
		t.Fatalf("deprecations = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/tenant", "token-a"); rec.Header().Get("Deprecation") != "" {
		t.Fatal("a current route was marked deprecated")
	}
}

// PRD 31: beta is offered by the operator, then chosen by the workspace.
func TestReleaseChannelNeedsTheOperatorsFlag(t *testing.T) {
	f := reliabilityFixture(t, false)
	if rec := f.sendWith(t, http.MethodPut, "/api/v1/release-channel", "token-a", map[string]any{"channel": "beta"}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("beta without the flag = %d", rec.Code)
	}
	f.platformFlag(t, "beta_release_channel", f.tenantA.Slug, true)
	if rec := f.sendWith(t, http.MethodPut, "/api/v1/release-channel", "token-a-analyst", map[string]any{"channel": "beta"}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst = %d", rec.Code)
	}
	if rec := f.sendWith(t, http.MethodPut, "/api/v1/release-channel", "token-a", map[string]any{"channel": "beta"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("beta with the flag = %d %s", rec.Code, rec.Body)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/release-channel", "token-a")
	if !strings.Contains(rec.Body.String(), `"channel":"beta"`) {
		t.Fatalf("channel = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/releases", "token-a"); !strings.Contains(rec.Body.String(), `"channel":"beta"`) {
		t.Fatalf("releases = %s", rec.Body)
	}
	if f.countAudit(t, "release_channel.set") != 1 {
		t.Fatal("channel change not audited")
	}
}
