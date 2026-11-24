package trust_test

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/dataspace-security/dssone/docs"
	"github.com/dataspace-security/dssone/internal/server/trust"
)

// The files the binary actually ships must load. This is the test that turns
// a bad edit to docs/trust/*.json into a CI failure instead of a broken page.
func TestShippedTrustDataLoads(t *testing.T) {
	sub, err := fs.Sub(docs.TrustFS, "trust")
	if err != nil {
		t.Fatal(err)
	}
	d, err := trust.Load(sub)
	if err != nil {
		t.Fatalf("docs/trust does not load: %v", err)
	}
	if len(d.NeverCollect) == 0 || len(d.Certifications) == 0 {
		t.Fatal("shipped data has no never-collect list or no certifications")
	}
	// The one honesty line the page exists to carry: nothing claims SOC 2
	// is done until there is a report to point at.
	for _, c := range d.Certifications {
		if c.Status == trust.CertComplete && c.EvidenceURL == "" {
			t.Errorf("%s is complete without evidence", c.Name)
		}
	}
}

const page = `{
  "updated_at": "2026-11-24",
  "contact": {"security_email": "security@example.com", "disclosure_url": ""},
  "hosting": {"statement": "Hosted.", "details": []},
  "compliance_mapping": {"summary": "Mapped.", "url": ""},
  "documents": [{"id": "dpa", "title": "DPA", "url": "", "note": ""}],
  "never_collect": [{"item": "File contents", "detail": "", "source": "docs"}],
  "certifications": [{"name": "SOC 2 Type II", "status": "audit_window_not_opened", "detail": "", "as_of": "2026-11-24", "evidence_url": ""}]
}`

const subs = `{"reviewed": "2026-11-24", "subprocessors": [
  {"name": "Mailer", "purpose": "email", "data": "addresses", "location": "India", "since": "", "url": "", "draft": false},
  {"name": "Unconfirmed", "purpose": "hosting", "data": "everything", "location": "?", "since": "", "url": "", "draft": true}
]}`

func adv(id, published string) string {
	return `{"id": "` + id + `", "title": "T", "published": "` + published + `", "updated": "", "severity": "high",
	  "cves": [], "affected": "all", "fixed_in": "", "summary": "S", "details": "", "action_required": "",
	  "credit": "", "withdrawn": false, "withdrawn_reason": ""}`
}

func load(t *testing.T, pageJSON, subsJSON string, advisories ...string) (trust.Data, error) {
	t.Helper()
	return trust.Load(fstest.MapFS{
		trust.PageFile:          {Data: []byte(pageJSON)},
		trust.SubprocessorsFile: {Data: []byte(subsJSON)},
		trust.AdvisoriesFile:    {Data: []byte(`{"advisories": [` + strings.Join(advisories, ",") + `]}`)},
	})
}

func TestLoadAcceptsAWellFormedSet(t *testing.T) {
	d, err := load(t, page, subs, adv("DSSONE-SA-2026-001", "2026-03-01"), adv("DSSONE-SA-2026-002", "2026-03-01"))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.PublicSubprocessors(); len(got) != 1 || got[0].Name != "Mailer" {
		t.Errorf("public sub-processors = %+v, want only the confirmed one", got)
	}
	if a, ok := d.Advisory("DSSONE-SA-2026-002"); !ok || a.Severity != "high" {
		t.Errorf("advisory lookup = %+v, %v", a, ok)
	}
	if _, ok := d.Advisory("DSSONE-SA-2026-009"); ok {
		t.Error("found an advisory that does not exist")
	}
	if p := trust.AdvisoryPath("DSSONE-SA-2026-001"); p != "/public/trust/advisories/DSSONE-SA-2026-001" {
		t.Errorf("permalink = %s", p)
	}
}

func TestLoadRefuses(t *testing.T) {
	cases := []struct {
		name       string
		page, subs string
		advisories []string
		want       string
	}{
		{"unknown field", strings.Replace(page, `"updated_at"`, `"updatd_at": "x", "updated_at"`, 1), subs, nil, "unknown field"},
		{"made-up certification status", strings.Replace(page, "audit_window_not_opened", "certified", 1), subs, nil, "is not one of"},
		{"complete without evidence", strings.Replace(page, "audit_window_not_opened", "complete", 1), subs, nil, "must link its evidence"},
		{"javascript link", strings.Replace(page, `"url": "", "note"`, `"url": "javascript:alert(1)", "note"`, 1), subs, nil, "https://"},
		{"plain http link", strings.Replace(page, `"disclosure_url": ""`, `"disclosure_url": "http://example.com"`, 1), subs, nil, "https://"},
		{"bad date", strings.Replace(page, `"as_of": "2026-11-24"`, `"as_of": "24/11/2026"`, 1), subs, nil, "YYYY-MM-DD"},
		{"empty never-collect", strings.Replace(page, `[{"item": "File contents", "detail": "", "source": "docs"}]`, `[]`, 1), subs, nil, "never_collect is empty"},
		{"never-collect without a source", strings.Replace(page, `"source": "docs"`, `"source": ""`, 1), subs, nil, "source is empty"},
		{"sub-processor without a location", page, strings.Replace(subs, `"location": "India"`, `"location": ""`, 1), nil, "location is empty"},
		{"advisory id shape", page, subs, []string{adv("SA-1", "2026-01-01")}, "DSSONE-SA-2026-001"},
		{"advisory inserted above an older one", page, subs,
			[]string{adv("DSSONE-SA-2026-002", "2026-02-01"), adv("DSSONE-SA-2026-001", "2026-03-01")}, "ids must increase"},
		{"advisory back-dated at the end", page, subs,
			[]string{adv("DSSONE-SA-2026-001", "2026-03-01"), adv("DSSONE-SA-2026-002", "2026-02-01")}, "new advisories go at the end"},
		{"duplicate advisory", page, subs,
			[]string{adv("DSSONE-SA-2026-001", "2026-03-01"), adv("DSSONE-SA-2026-001", "2026-03-01")}, "duplicate id"},
		{"advisory year mismatch", page, subs, []string{adv("DSSONE-SA-2025-001", "2026-03-01")}, "year does not match"},
		{"withdrawn without a reason", page, subs,
			[]string{strings.Replace(adv("DSSONE-SA-2026-001", "2026-03-01"), `"withdrawn": false`, `"withdrawn": true`, 1)}, "must say why"},
		{"bad severity", page, subs,
			[]string{strings.Replace(adv("DSSONE-SA-2026-001", "2026-03-01"), `"high"`, `"severe"`, 1)}, "severity"},
		{"bad CVE", page, subs,
			[]string{strings.Replace(adv("DSSONE-SA-2026-001", "2026-03-01"), `"cves": []`, `"cves": ["CVE-26-1"]`, 1)}, "not a CVE id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.page, tc.subs, tc.advisories...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestStatusLabelsAreFixedWording(t *testing.T) {
	if got := trust.StatusLabel(trust.CertWindowNotOpened); got != "Audit window not yet opened" {
		t.Errorf("label = %q", got)
	}
	if trust.StatusLabel("certified") != "" {
		t.Error("an unknown status has a label")
	}
}
