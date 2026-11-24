package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The public trust page: served signed out, built from the operator's data
// files, never from the database, with drafts left out and every value
// escaped.

const trustPageJSON = `{
  "updated_at": "2026-11-24",
  "contact": {"security_email": "security@dss.example", "disclosure_url": "https://dss.example/disclosure"},
  "hosting": {"statement": "Hosted in the region you pick.", "details": ["One region per deployment."]},
  "compliance_mapping": {"summary": "Mapped to DPDP and RBI.", "url": ""},
  "documents": [
    {"id": "dpa", "title": "Data Processing Agreement", "url": "", "note": ""},
    {"id": "wp", "title": "Security whitepaper", "url": "https://dss.example/wp.pdf", "note": ""}
  ],
  "never_collect": [{"item": "Keystrokes", "detail": "None.", "source": "web/extension/README.md"}],
  "certifications": [{"name": "SOC 2 Type II", "status": "audit_window_not_opened", "detail": "", "as_of": "2026-11-24", "evidence_url": ""}]
}`

const trustSubsJSON = `{"reviewed": "2026-11-20", "subprocessors": [
  {"name": "Mailer Ltd", "purpose": "email", "data": "addresses", "location": "India", "since": "", "url": "", "draft": false},
  {"name": "Unconfirmed Hosting Co", "purpose": "hosting", "data": "everything", "location": "?", "since": "", "url": "", "draft": true}
]}`

const trustAdvisoriesJSON = `{"advisories": [
  {"id": "DSSONE-SA-2026-001", "title": "Old <b>bug</b>", "published": "2026-02-01", "updated": "", "severity": "low",
   "cves": [], "affected": "console", "fixed_in": "2026.02", "summary": "Fixed.", "details": "", "action_required": "",
   "credit": "", "withdrawn": false, "withdrawn_reason": ""},
  {"id": "DSSONE-SA-2026-002", "title": "Newer issue", "published": "2026-06-01", "updated": "2026-06-03", "severity": "high",
   "cves": ["CVE-2026-12345"], "affected": "agent", "fixed_in": "", "summary": "<script>alert(1)</script>", "details": "",
   "action_required": "Upgrade.", "credit": "A researcher", "withdrawn": false, "withdrawn_reason": ""}
]}`

func trustFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) {
		o.Status = status.New(storetest.Start(t).DB, status.Options{Region: "India · ap-south-1"})
		o.Trust = fstest.MapFS{
			"trust.json":         {Data: []byte(trustPageJSON)},
			"subprocessors.json": {Data: []byte(trustSubsJSON)},
			"advisories.json":    {Data: []byte(trustAdvisoriesJSON)},
		}
	})
}

func TestTrustJSONIsPublicAndComplete(t *testing.T) {
	f := trustFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/trust", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/trust = %d: %s", rec.Code, rec.Body)
	}
	var got struct {
		Hosting struct {
			DeploymentRegion string `json:"deployment_region"`
			SignupRegions    []struct {
				Code, Name string
			} `json:"signup_regions"`
		} `json:"hosting"`
		Compliance struct {
			Frameworks []struct {
				ID          string                 `json:"id"`
				Controls    int                    `json:"controls"`
				Checks      int                    `json:"checks"`
				Highlight   bool                   `json:"highlight"`
				ControlList []struct{ Ref string } `json:"control_list"`
			} `json:"frameworks"`
		} `json:"compliance"`
		Certifications []struct {
			StatusLabel string `json:"status_label"`
		} `json:"certifications"`
		Subprocessors []struct{ Name string } `json:"subprocessors"`
		Advisories    []struct {
			ID        string `json:"id"`
			Permalink string `json:"permalink"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Hosting.DeploymentRegion != "India · ap-south-1" {
		t.Errorf("deployment region = %q", got.Hosting.DeploymentRegion)
	}
	if len(got.Hosting.SignupRegions) != 3 || got.Hosting.SignupRegions[0].Code != "ap-south-1" || got.Hosting.SignupRegions[0].Name != "India" {
		t.Errorf("signup regions = %+v", got.Hosting.SignupRegions)
	}
	var dpdp bool
	for _, fw := range got.Compliance.Frameworks {
		if fw.ID == "dpdp" {
			dpdp = fw.Highlight && fw.Controls > 0 && fw.Checks > 0 && len(fw.ControlList) == fw.Controls
		}
		if fw.ID == "gdpr" && len(fw.ControlList) != 0 {
			t.Error("a non-India framework is listed control by control")
		}
	}
	if !dpdp {
		t.Errorf("DPDP is missing or not listed in full: %+v", got.Compliance.Frameworks)
	}
	if len(got.Certifications) != 1 || got.Certifications[0].StatusLabel != "Audit window not yet opened" {
		t.Errorf("certifications = %+v", got.Certifications)
	}
	if len(got.Subprocessors) != 1 || got.Subprocessors[0].Name != "Mailer Ltd" {
		t.Errorf("sub-processors = %+v, want the draft left out", got.Subprocessors)
	}
	if len(got.Advisories) != 2 || got.Advisories[0].ID != "DSSONE-SA-2026-002" ||
		got.Advisories[0].Permalink != "/public/trust/advisories/DSSONE-SA-2026-002" {
		t.Errorf("advisories = %+v, want newest first with permalinks", got.Advisories)
	}
	if strings.Contains(rec.Body.String(), "Unconfirmed Hosting Co") {
		t.Error("a draft sub-processor reached the public JSON")
	}
}

func TestTrustPageHTML(t *testing.T) {
	f := trustFixture(t)
	rec := f.do(t, http.MethodGet, "/public/trust", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /public/trust = %d: %s", rec.Code, rec.Body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP = %q", csp)
	}
	body := rec.Body.String()
	for _, need := range []string{
		"This deployment runs in: India · ap-south-1",
		"What we never collect", "Keystrokes",
		"SOC 2 Type II", "Audit window not yet opened",
		"Data Processing Agreement: not published yet.",
		`<a href="https://dss.example/wp.pdf">Security whitepaper</a>`,
		"Mailer Ltd", "list reviewed 2026-11-20",
		`<a href="/public/trust/advisories/DSSONE-SA-2026-002">DSSONE-SA-2026-002</a>`,
		"Old &lt;b&gt;bug&lt;/b&gt;",
		"mailto:security@dss.example",
	} {
		if !strings.Contains(body, need) {
			t.Errorf("page is missing %q", need)
		}
	}
	for _, never := range []string{"Unconfirmed Hosting Co", "<b>bug</b>", "<script"} {
		if strings.Contains(body, never) {
			t.Errorf("page contains %q", never)
		}
	}
}

func TestTrustAdvisoryHasAPermanentPage(t *testing.T) {
	f := trustFixture(t)
	rec := f.do(t, http.MethodGet, "/public/trust/advisories/DSSONE-SA-2026-002", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("advisory page = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, need := range []string{"DSSONE-SA-2026-002: Newer issue", "CVE-2026-12345", "not yet fixed", "Upgrade.",
		"&lt;script&gt;alert(1)&lt;/script&gt;", "updated 2026-06-03"} {
		if !strings.Contains(body, need) {
			t.Errorf("advisory page is missing %q", need)
		}
	}
	if strings.Contains(body, "<script>") {
		t.Error("advisory summary was not escaped")
	}
	if rec := f.do(t, http.MethodGet, "/public/trust/advisories/DSSONE-SA-2026-999", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown advisory = %d, want 404", rec.Code)
	}
}

// The shipped data, through the real server: loads, and says the honest thing
// about SOC 2.
func TestTrustPageServesShippedData(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/public/trust", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /public/trust = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, need := range []string{"SOC 2 Type II", "Audit window not yet opened", "No security advisories have been published."} {
		if !strings.Contains(body, need) {
			t.Errorf("shipped page is missing %q", need)
		}
	}
}

func TestTrustPageAnswers503OnBadData(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Trust = fstest.MapFS{"trust.json": {Data: []byte(`{}`)}}
	})
	for _, path := range []string{"/api/v1/trust", "/public/trust"} {
		if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s with broken data = %d, want 503", path, rec.Code)
		}
	}
}
