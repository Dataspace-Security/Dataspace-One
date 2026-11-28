package api

import (
	"bytes"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"sort"
	"sync"

	"github.com/dataspace-security/dssone/docs"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/trust"
)

// The public trust page: what a buyer's security reviewer checks before
// signing. GET /api/v1/trust (JSON, for the console's /trust page),
// GET /public/trust (server-rendered HTML), and one permanent address per
// security advisory, GET /public/trust/advisories/{id}.
//
// No sign-in and no tenant data. Everything comes from the operator's
// docs/trust/*.json (embedded; see internal/server/trust for the checks),
// from this deployment's -region flag, and from the compliance catalogue in
// code -- never from the database -- so the page answers even when the
// database does not, and cannot show one tenant anything about another.

// trustSource is the data behind the page, parsed once per server.
type trustSource struct {
	fsys fs.FS
	once sync.Once
	data trust.Data
	err  error
}

// newTrustSource reads fsys, or the embedded docs/trust when fsys is nil.
func newTrustSource(fsys fs.FS) *trustSource { return &trustSource{fsys: fsys} }

// load parses the data once. The shipped files are checked by
// internal/server/trust's tests, so an error here means a binary built from
// files that never passed them; the page then answers 503 rather than
// rendering claims nobody checked.
func (t *trustSource) load() (trust.Data, error) {
	t.once.Do(func() {
		fsys := t.fsys
		if fsys == nil {
			sub, err := fs.Sub(docs.TrustFS, "trust")
			if err != nil {
				t.err = err
				return
			}
			fsys = sub
		}
		t.data, t.err = trust.Load(fsys)
	})
	return t.data, t.err
}

// signupRegionNames names the regions a workspace can be created in, as the
// sign-up form does (web/console/src/lib/signup.ts REGIONS).
var signupRegionNames = map[string][2]string{
	"ap-south-1":   {"India", "Mumbai"},
	"eu-central-1": {"European Union", "Frankfurt"},
	"us-west-2":    {"United States", "Oregon"},
}

type trustRegion struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Location string `json:"location"`
}

type trustHosting struct {
	// DeploymentRegion is this deployment's -region label; empty when the
	// operator has not set one, which the page says rather than guessing.
	DeploymentRegion string        `json:"deployment_region"`
	Statement        string        `json:"statement"`
	Details          []string      `json:"details"`
	SignupRegions    []trustRegion `json:"signup_regions"`
}

type trustControl struct {
	Ref   string `json:"ref"`
	Title string `json:"title"`
}

type trustFramework struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Authority string `json:"authority"`
	Controls  int    `json:"controls"`
	// Checks is the number of distinct automated checks the controls cite.
	Checks int `json:"checks"`
	// Highlight marks the India frameworks the page lists in full.
	Highlight   bool           `json:"highlight"`
	ControlList []trustControl `json:"control_list,omitempty"`
}

type trustCompliance struct {
	Summary    string           `json:"summary"`
	URL        string           `json:"url"`
	Frameworks []trustFramework `json:"frameworks"`
}

type trustCertification struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	StatusLabel string `json:"status_label"`
	Detail      string `json:"detail"`
	AsOf        string `json:"as_of"`
	EvidenceURL string `json:"evidence_url"`
}

type trustSubprocessor struct {
	Name     string `json:"name"`
	Purpose  string `json:"purpose"`
	Data     string `json:"data"`
	Location string `json:"location"`
	Since    string `json:"since"`
	URL      string `json:"url"`
}

type trustAdvisory struct {
	trust.Advisory
	Permalink string `json:"permalink"`
}

type trustResponse struct {
	UpdatedAt             string               `json:"updated_at"`
	Contact               trust.Contact        `json:"contact"`
	Hosting               trustHosting         `json:"hosting"`
	Compliance            trustCompliance      `json:"compliance"`
	Documents             []trust.Document     `json:"documents"`
	NeverCollect          []trust.NeverItem    `json:"never_collect"`
	Certifications        []trustCertification `json:"certifications"`
	SubprocessorsReviewed string               `json:"subprocessors_reviewed"`
	Subprocessors         []trustSubprocessor  `json:"subprocessors"`
	// Advisories are newest first, the order a reader wants; the file is
	// oldest first, the order an append-only list is kept in.
	Advisories []trustAdvisory `json:"advisories"`
}

// India first: these are listed control by control on the page.
var trustHighlighted = map[string]bool{"dpdp": true, "rbi-csf": true}

func trustFrameworks() []trustFramework {
	out := []trustFramework{}
	for _, f := range compliance.Frameworks() {
		checks := map[string]bool{}
		tf := trustFramework{ID: f.ID, Name: f.Name, Authority: f.Authority,
			Controls: len(f.Controls), Highlight: trustHighlighted[f.ID]}
		for _, c := range f.Controls {
			for _, p := range c.Probes {
				checks[p] = true
			}
			if tf.Highlight {
				tf.ControlList = append(tf.ControlList, trustControl{Ref: c.Ref, Title: c.Title})
			}
		}
		tf.Checks = len(checks)
		out = append(out, tf)
	}
	return out
}

func (s *Server) trustSnapshot() (trustResponse, error) {
	d, err := s.trust.load()
	if err != nil {
		return trustResponse{}, err
	}
	resp := trustResponse{
		UpdatedAt: d.UpdatedAt,
		Contact:   d.Contact,
		Hosting: trustHosting{
			DeploymentRegion: s.status.Region(),
			Statement:        d.Hosting.Statement,
			Details:          append([]string{}, d.Hosting.Details...),
		},
		Compliance: trustCompliance{
			Summary: d.ComplianceMapping.Summary, URL: d.ComplianceMapping.URL,
			Frameworks: trustFrameworks(),
		},
		Documents:             append([]trust.Document{}, d.Documents...),
		NeverCollect:          append([]trust.NeverItem{}, d.NeverCollect...),
		Certifications:        []trustCertification{},
		SubprocessorsReviewed: d.SubprocessorsReviewed,
		Subprocessors:         []trustSubprocessor{},
		Advisories:            []trustAdvisory{},
	}
	codes := make([]string, 0, len(signupRegions))
	for code := range signupRegions {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		r := trustRegion{Code: code, Name: code}
		if n, ok := signupRegionNames[code]; ok {
			r.Name, r.Location = n[0], n[1]
		}
		resp.Hosting.SignupRegions = append(resp.Hosting.SignupRegions, r)
	}
	for _, c := range d.Certifications {
		resp.Certifications = append(resp.Certifications, trustCertification{
			Name: c.Name, Status: c.Status, StatusLabel: trust.StatusLabel(c.Status),
			Detail: c.Detail, AsOf: c.AsOf, EvidenceURL: c.EvidenceURL,
		})
	}
	for _, sp := range d.PublicSubprocessors() {
		resp.Subprocessors = append(resp.Subprocessors, trustSubprocessor{
			Name: sp.Name, Purpose: sp.Purpose, Data: sp.Data, Location: sp.Location, Since: sp.Since, URL: sp.URL,
		})
	}
	for i := len(d.Advisories) - 1; i >= 0; i-- {
		a := d.Advisories[i]
		if a.CVEs == nil {
			a.CVEs = []string{}
		}
		resp.Advisories = append(resp.Advisories, trustAdvisory{Advisory: a, Permalink: trust.AdvisoryPath(a.ID)})
	}
	return resp, nil
}

func (s *Server) trustUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("trust page data does not load", "err", err)
	writeError(w, r, http.StatusServiceUnavailable, "the trust page is unavailable")
}

func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	resp, err := s.trustSnapshot()
	if err != nil {
		s.trustUnavailable(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleTrustPage(w http.ResponseWriter, r *http.Request) {
	resp, err := s.trustSnapshot()
	if err != nil {
		s.trustUnavailable(w, r, err)
		return
	}
	writeTrustHTML(w, r, trustPageTmpl, resp)
}

func (s *Server) handleTrustAdvisoryPage(w http.ResponseWriter, r *http.Request) {
	resp, err := s.trustSnapshot()
	if err != nil {
		s.trustUnavailable(w, r, err)
		return
	}
	id := r.PathValue("id")
	for _, a := range resp.Advisories {
		if a.ID == id {
			writeTrustHTML(w, r, trustAdvisoryTmpl, a)
			return
		}
	}
	writeError(w, r, http.StatusNotFound, "no such advisory")
}

func writeTrustHTML(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) {
	// Rendered to a buffer first so a template error cannot leave a half page
	// behind a 200.
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		slog.Error("render trust page", "err", err)
		writeError(w, r, http.StatusInternalServerError, "render failed")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", statusPageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// Same shape and rules as the status page: no JavaScript, inline CSS only,
// html/template escaping every value, and only https:// or site-relative
// links (internal/server/trust refuses anything else at load).
const trustPageStyle = `<style>
body{font-family:system-ui,sans-serif;margin:0;background:#fff;color:#111;line-height:1.5}
main,header,footer{max-width:52rem;margin:0 auto;padding:1rem}
table{width:100%;border-collapse:collapse}
caption{text-align:left;font-weight:600;padding:.5rem 0}
th,td{text-align:left;border-bottom:1px solid #767676;padding:.5rem;vertical-align:top}
.note{color:#444}
.pill{display:inline-block;border:1px solid #111;border-radius:1rem;padding:0 .5rem;font-size:.9rem}
section{margin-bottom:2rem}
ul{padding-left:1.25rem}
</style>`

var trustPageTmpl = template.Must(template.New("trust").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Trust and security: DSS ONE</title>
` + trustPageStyle + `
</head>
<body>
<header>
<h1>Trust and security</h1>
<p class="note">Last reviewed {{.UpdatedAt}}.{{with .Contact.SecurityEmail}} Questions: <a href="mailto:{{.}}">{{.}}</a>.{{end}}{{with .Contact.DisclosureURL}} <a href="{{.}}">Vulnerability disclosure policy</a>.{{end}} Service health: <a href="/public/status">status page</a>.</p>
</header>
<main>
<section aria-labelledby="hosting">
<h2 id="hosting">Where your data is hosted</h2>
<p><strong>This deployment runs in: {{if .Hosting.DeploymentRegion}}{{.Hosting.DeploymentRegion}}{{else}}not stated by its operator{{end}}.</strong></p>
<p>{{.Hosting.Statement}}</p>
{{if .Hosting.Details}}<ul>{{range .Hosting.Details}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p class="note">Regions offered at sign-up: {{range $i, $r := .Hosting.SignupRegions}}{{if $i}}, {{end}}{{$r.Name}}{{with $r.Location}} ({{.}}){{end}} <code>{{$r.Code}}</code>{{end}}.</p>
</section>

<section aria-labelledby="compliance">
<h2 id="compliance">Regulatory mapping</h2>
<p>{{.Compliance.Summary}}</p>
{{if .Compliance.URL}}<p><a href="{{.Compliance.URL}}">Read the full mapping</a></p>{{else}}<p class="note">Customers see the full mapping, with live results for their own workspace, in the console's Compliance Center. A published copy is not available yet.</p>{{end}}
<table>
<caption>Frameworks the product maps to</caption>
<thead><tr><th scope="col">Framework</th><th scope="col">Controls mapped</th><th scope="col">Automated checks cited</th></tr></thead>
<tbody>
{{range .Compliance.Frameworks}}<tr><th scope="row">{{.Name}}<div class="note">{{.Authority}}</div>{{if .ControlList}}<ul>{{range .ControlList}}<li>{{.Ref}}: {{.Title}}</li>{{end}}</ul>{{end}}</th><td>{{.Controls}}</td><td>{{.Checks}}</td></tr>
{{end}}</tbody>
</table>
</section>

<section aria-labelledby="never">
<h2 id="never">What we never collect</h2>
<ul>
{{range .NeverCollect}}<li><strong>{{.Item}}.</strong> {{.Detail}} <span class="note">Source: {{.Source}}</span></li>
{{end}}</ul>
</section>

<section aria-labelledby="certs">
<h2 id="certs">Certifications and assessments</h2>
<table>
<caption>Where each one stands today, stated as it is</caption>
<thead><tr><th scope="col">Certification</th><th scope="col">Status</th><th scope="col">As of</th></tr></thead>
<tbody>
{{range .Certifications}}<tr><th scope="row">{{.Name}}{{with .Detail}}<div class="note">{{.}}</div>{{end}}</th><td><span class="pill">{{.StatusLabel}}</span>{{with .EvidenceURL}} <a href="{{.}}">Evidence</a>{{end}}</td><td>{{.AsOf}}</td></tr>
{{end}}</tbody>
</table>
</section>

<section aria-labelledby="docs">
<h2 id="docs">Documents</h2>
<ul>
{{range .Documents}}<li>{{if .URL}}<a href="{{.URL}}">{{.Title}}</a>{{else}}{{.Title}}: not published yet.{{end}}{{with .Note}} <span class="note">{{.}}</span>{{end}}</li>
{{end}}</ul>
</section>

<section aria-labelledby="subprocessors">
<h2 id="subprocessors">Sub-processors</h2>
{{if .Subprocessors}}<table>
<caption>Third parties that process customer data for the hosted service (list reviewed {{.SubprocessorsReviewed}})</caption>
<thead><tr><th scope="col">Name</th><th scope="col">Purpose</th><th scope="col">Data</th><th scope="col">Location</th></tr></thead>
<tbody>
{{range .Subprocessors}}<tr><th scope="row">{{if .URL}}<a href="{{.URL}}">{{.Name}}</a>{{else}}{{.Name}}{{end}}</th><td>{{.Purpose}}</td><td>{{.Data}}</td><td>{{.Location}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p>No sub-processors are listed. (List reviewed {{.SubprocessorsReviewed}}.)</p>{{end}}
</section>

<section aria-labelledby="bulletin">
<h2 id="bulletin">Security bulletin</h2>
{{if .Advisories}}<ul>
{{range .Advisories}}<li><a href="{{.Permalink}}">{{.ID}}</a>: {{.Title}} <span class="pill">{{.Severity}}</span> <span class="note">published {{.Published}}{{with .Updated}}, updated {{.}}{{end}}{{if .Withdrawn}}, withdrawn{{end}}</span></li>
{{end}}</ul>{{else}}<p>No security advisories have been published.</p>{{end}}
</section>
</main>
<footer><p class="note">Dates are YYYY-MM-DD.</p></footer>
</body>
</html>
`))

var trustAdvisoryTmpl = template.Must(template.New("advisory").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.ID}}: {{.Title}}</title>
` + trustPageStyle + `
</head>
<body>
<header>
<p><a href="/public/trust#bulletin">Security bulletin</a></p>
<h1>{{.ID}}: {{.Title}}</h1>
{{if .Withdrawn}}<p><strong>Withdrawn.</strong> {{.WithdrawnReason}}</p>{{end}}
</header>
<main>
<table>
<tbody>
<tr><th scope="row">Severity</th><td>{{.Severity}}</td></tr>
<tr><th scope="row">Published</th><td>{{.Published}}{{with .Updated}} (updated {{.}}){{end}}</td></tr>
{{if .CVEs}}<tr><th scope="row">CVE</th><td>{{range $i, $c := .CVEs}}{{if $i}}, {{end}}{{$c}}{{end}}</td></tr>{{end}}
<tr><th scope="row">Affected</th><td>{{.Affected}}</td></tr>
<tr><th scope="row">Fixed in</th><td>{{if .FixedIn}}{{.FixedIn}}{{else}}not yet fixed{{end}}</td></tr>
<tr><th scope="row">Action required</th><td>{{if .ActionRequired}}{{.ActionRequired}}{{else}}None{{end}}</td></tr>
{{with .Credit}}<tr><th scope="row">Credit</th><td>{{.}}</td></tr>{{end}}
</tbody>
</table>
<h2>Summary</h2>
<p>{{.Summary}}</p>
{{with .Details}}<h2>Details</h2>
<p>{{.}}</p>{{end}}
</main>
<footer><p class="note">Permanent address: {{.Permalink}}</p></footer>
</body>
</html>
`))
