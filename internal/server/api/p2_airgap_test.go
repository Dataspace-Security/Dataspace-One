package api_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/api"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

const kevFile = `{"title":"CISA KEV","catalogVersion":"2026.12.01","dateReleased":"2026-12-01T00:00:00Z","count":1,
	"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"OpenSSL","product":"OpenSSL","vulnerabilityName":"x",
	"dateAdded":"2026-11-30","shortDescription":"y","requiredAction":"z","dueDate":"2026-12-21","knownRansomwareCampaignUse":"Unknown"}]}`

func TestOfflineBundleExportImportAndStaleness(t *testing.T) {
	objects, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var svc *patchsvc.Service
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		// The deployment signing key is a singleton sealed under the KEK of
		// whichever fixture made it first; this fixture's KEK is new, so
		// the test mints its own key.
		if _, err := env.AdminConn(t).Exec(context.Background(), `delete from patch_signing_key`); err != nil {
			t.Fatal(err)
		}
		svc, err = patchsvc.New(env.DB, objects, o.Sealer, patchsvc.Options{})
		if err != nil {
			t.Fatal(err)
		}
		o.Patch = svc
		o.AgentDistDir = t.TempDir()
	})
	grantPatcher(t, f, f.tenantA.ID)
	ctx := context.Background()
	if _, err := svc.ImportKEV(ctx, f.tenantA.ID, "user:test", []byte(kevFile)); err != nil {
		t.Fatal(err)
	}
	importCatalogue(t, f)

	if rec := f.do(t, http.MethodPost, "/api/v1/airgap/export?kind=monthly", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst export = %d", rec.Code)
	}
	rec := f.do(t, http.MethodPost, "/api/v1/airgap/export?kind=monthly", "token-a")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-tar" {
		t.Fatalf("export = %d %.300s", rec.Code, rec.Body)
	}
	bundle := rec.Body.Bytes()

	// Workspace B has not registered the exporter's key: refused.
	grantPatcher(t, f, f.tenantB.ID)
	if rec := f.p2send(t, http.MethodPost, "/api/v1/airgap/import", "token-b", bundle); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "trusted key") {
		t.Fatalf("untrusted import = %d %s", rec.Code, rec.Body)
	}
	pub := string(manifest.EncodePublic(svc.SigningPublicKey()))
	if _, err := svc.RegisterTrustedKey(ctx, f.tenantB.ID, "user:test", pub, nil); err != nil {
		t.Fatal(err)
	}
	// A byte changed in a section fails the manifest check.
	tampered := bytes.Replace(bundle, []byte("CVE-2024-0001"), []byte("CVE-2024-0009"), 1)
	if rec := f.p2send(t, http.MethodPost, "/api/v1/airgap/import", "token-b", tampered); rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered import = %d %s", rec.Code, rec.Body)
	}
	rec = f.p2send(t, http.MethodPost, "/api/v1/airgap/import", "token-b", bundle)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kev"`) || !strings.Contains(rec.Body.String(), `"vuln_catalogue"`) {
		t.Fatalf("import = %d %s", rec.Code, rec.Body)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/airgap/import", "token-b", bundle); rec.Code != http.StatusConflict {
		t.Fatalf("second import = %d", rec.Code)
	}
	// B now holds the catalogue and KEV list; the feed is fresh.
	rec = f.do(t, http.MethodGet, "/api/v1/vulnerabilities", "token-b")
	if !strings.Contains(rec.Body.String(), `"record_count":1`) {
		t.Fatalf("catalogue after import = %s", rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/airgap/status", "token-b")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stale":false`) || !strings.Contains(rec.Body.String(), `"kind":"monthly"`) {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}

	// An emergency KEV bundle carries only the KEV list.
	rec = f.do(t, http.MethodPost, "/api/v1/airgap/export?kind=kev_emergency&days=7", "token-a")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sections/vuln_catalogue.json") {
		t.Fatalf("emergency export = %d", rec.Code)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/airgap/import", "token-b", rec.Body.Bytes()); rec.Code != http.StatusOK {
		t.Fatalf("emergency import = %d %s", rec.Code, rec.Body)
	}
}

func TestCERTInReportAndIndiaReadiness(t *testing.T) {
	f := newFixture(t)
	incidentID := seedIncidentWithMatches(t, f, []protocol.MatchSummary{{Detector: "aadhaar", Count: 3, Confidence: 0.98}}, nil)
	path := "/api/v1/incidents/" + incidentID.String() + "/cert-in"
	if rec := f.do(t, http.MethodGet, path, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst = %d", rec.Code)
	}
	rec := f.do(t, http.MethodGet, path, "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("cert-in = %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["organisation"] != "alpha-bank" && !strings.Contains(got["organisation"].(string), "alpha") {
		t.Errorf("organisation = %v", got["organisation"])
	}
	for _, k := range []string{"report_due_by", "incident_type", "affected_systems", "contact_email", "log_retention_meets_180_days"} {
		if _, ok := got[k]; !ok {
			t.Errorf("report lacks %s", k)
		}
	}
	if got["contact_email"] != "[TO COMPLETE]" || got["log_retention_meets_180_days"] != true {
		t.Errorf("report = %v", got)
	}
	rec = f.do(t, http.MethodGet, path+"?format=text", "token-a")
	if !strings.Contains(rec.Body.String(), "CERT-IN INCIDENT REPORT") || !strings.Contains(rec.Body.String(), "aadhaar") {
		t.Fatalf("text = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, path, "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("other workspace = %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/india-readiness", "token-a-auditor")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id":"log_retention_180","title":"Logs are kept for at least 180 days (CERT-In directions, 2022)","passed":true`) ||
		!strings.Contains(rec.Body.String(), `"id":"data_localisation"`) {
		t.Fatalf("readiness = %d %s", rec.Code, rec.Body)
	}
}

func TestDistributionRegions(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"object_store_url": "https://mumbai.objects.example/pkgs", "is_default": true, "sites": []string{"BOM-1", "PNQ-2"}}
	if rec := f.p2send(t, http.MethodPut, "/api/v1/distribution/regions/ap-south-1", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst = %d", rec.Code)
	}
	if rec := f.p2send(t, http.MethodPut, "/api/v1/distribution/regions/ap-south-1", "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("put = %d %s", rec.Code, rec.Body)
	}
	if rec := f.p2send(t, http.MethodPut, "/api/v1/distribution/regions/eu-west-1", "token-a",
		map[string]any{"object_store_url": "http://plain.example", "sites": []string{}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("http store = %d", rec.Code)
	}
	// A site moves to the region that names it last.
	if rec := f.p2send(t, http.MethodPut, "/api/v1/distribution/regions/ap-south-2", "token-a",
		map[string]any{"sites": []string{"PNQ-2"}}); rec.Code != http.StatusOK {
		t.Fatalf("second region = %d", rec.Code)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/distribution/regions", "token-a-analyst")
	if !strings.Contains(rec.Body.String(), `"region":"ap-south-1","object_store_url":"https://mumbai.objects.example/pkgs","is_default":true,"sites":["BOM-1"]`) ||
		!strings.Contains(rec.Body.String(), `"region":"ap-south-2","object_store_url":"","is_default":false,"sites":["PNQ-2"]`) {
		t.Fatalf("regions = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/distribution/regions", "token-b"); !strings.Contains(rec.Body.String(), `"regions":[]`) {
		t.Fatalf("tenant B = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/distribution/regions/ap-south-2", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d", rec.Code)
	}
}
