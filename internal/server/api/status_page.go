package api

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
)

// GET /public/status: the status page as server-rendered HTML.
//
// It renders exactly the statusResponse GET /api/v1/status returns -- built by
// the same statusSnapshot -- and nothing else, so it cannot show a tenant
// anything the JSON does not, and the JSON is pinned by an allowlist test. No
// request input reaches the template. html/template escapes every value; there
// is no JavaScript, only inline CSS, and the CSP forbids anything more.
//
// The path is /public/status rather than /status because the console SPA may
// own /status; console.go's apiPrefixes routes it to this handler.

const statusPageCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"

type statusPageView struct {
	Banner      string
	Overall     string
	Region      string
	UpdatedAt   string
	Components  []statusPageComponent
	Open        []statusPageIncident
	Recent      []statusPageIncident
	HasIncident bool
}

type statusPageComponent struct {
	Name    string
	Note    string
	Label   string // text status, never colour alone
	Status  string
	Uptime  string
	History string
}

type statusPageIncident struct {
	Title      string
	State      string
	Region     string
	Started    string
	Postmortem string
	Updates    []statusPageUpdate
}

type statusPageUpdate struct {
	State string
	Text  string
	At    string
}

var statusLabels = map[string]string{
	"ok": "Operational", "degraded": "Degraded", "outage": "Outage",
}

var statusBanners = map[string]string{
	"ok":       "All systems operational",
	"degraded": "Some systems are degraded",
	"outage":   "Service disruption",
}

const statusTimeFormat = "2006-01-02 15:04 UTC"

func newStatusPageView(resp statusResponse) statusPageView {
	v := statusPageView{
		Overall:   resp.Overall,
		Banner:    statusBanners[resp.Overall],
		Region:    resp.Region,
		UpdatedAt: resp.UpdatedAt.UTC().Format(statusTimeFormat),
	}
	if v.Banner == "" {
		v.Banner = "Status unknown"
	}
	for _, c := range resp.Components {
		counts := map[string]int{}
		for _, d := range c.History {
			counts[d]++
		}
		label := statusLabels[c.Status]
		if label == "" {
			label = "Unknown"
		}
		uptime := "no data yet"
		if c.Uptime90d != nil {
			uptime = fmt.Sprintf("%.2f%%", *c.Uptime90d)
		}
		v.Components = append(v.Components, statusPageComponent{
			Name: c.Name, Note: c.Note, Label: label, Status: c.Status, Uptime: uptime,
			History: fmt.Sprintf("%d days operational, %d degraded, %d outage, %d without data",
				counts["ok"], counts["degraded"], counts["outage"], counts["none"]),
		})
	}
	for _, inc := range resp.Incidents {
		pi := statusPageIncident{
			Title: inc.Title, State: inc.State, Region: inc.Region,
			Started:    inc.CreatedAt.UTC().Format(statusTimeFormat),
			Postmortem: inc.Postmortem,
		}
		for _, u := range inc.Updates {
			pi.Updates = append(pi.Updates, statusPageUpdate{
				State: u.State, Text: u.Text, At: u.CreatedAt.UTC().Format(statusTimeFormat)})
		}
		if inc.State == "resolved" {
			v.Recent = append(v.Recent, pi)
		} else {
			v.Open = append(v.Open, pi)
		}
	}
	v.HasIncident = len(v.Open)+len(v.Recent) > 0
	return v
}

var statusPageTmpl = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60">
<title>Service status: {{.Banner}}</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#fff;color:#111;line-height:1.5}
main,header,footer{max-width:48rem;margin:0 auto;padding:1rem}
.banner{border:2px solid #111;border-radius:.5rem;padding:1rem;font-size:1.25rem;font-weight:600}
.banner.ok{background:#e6f4ea}.banner.degraded{background:#fff4d6}.banner.outage{background:#fde7e9}
table{width:100%;border-collapse:collapse}
caption{text-align:left;font-weight:600;padding:.5rem 0}
th,td{text-align:left;border-bottom:1px solid #767676;padding:.5rem;vertical-align:top}
.note{color:#444}
ul{padding-left:1.25rem}
</style>
</head>
<body>
<header>
<h1>Service status</h1>
{{if .Region}}<p>Region: {{.Region}}</p>{{end}}
</header>
<main>
<section aria-labelledby="overall">
<h2 id="overall">Overall</h2>
<p class="banner {{.Overall}}" role="status">{{.Banner}}</p>
<p class="note">Last updated {{.UpdatedAt}}. This page refreshes every 60 seconds.</p>
</section>
<section aria-labelledby="components">
<h2 id="components">Components</h2>
<table>
<caption>Current status and 90-day history of each component</caption>
<thead><tr><th scope="col">Component</th><th scope="col">Status</th><th scope="col">90-day uptime</th><th scope="col">90-day history</th></tr></thead>
<tbody>
{{range .Components}}<tr><th scope="row">{{.Name}}<div class="note">{{.Note}}</div></th><td>{{.Label}}</td><td>{{.Uptime}}</td><td>{{.History}}</td></tr>
{{end}}</tbody>
</table>
</section>
<section aria-labelledby="incidents">
<h2 id="incidents">Incidents</h2>
{{if not .HasIncident}}<p>No incidents reported.</p>{{end}}
{{if .Open}}<h3>Open incidents</h3>
{{template "incidents" .Open}}{{end}}
{{if .Recent}}<h3>Recent incidents</h3>
{{template "incidents" .Recent}}{{end}}
</section>
</main>
<footer><p class="note">Times are UTC.</p></footer>
</body>
</html>
{{define "incidents"}}{{range .}}<article>
<h4>{{.Title}} ({{.State}})</h4>
<p class="note">Started {{.Started}}{{if .Region}} · {{.Region}}{{end}}</p>
<ul>
{{range .Updates}}<li><strong>{{.State}}</strong> · {{.At}}: {{.Text}}</li>
{{end}}</ul>
{{if .Postmortem}}<p>After it was resolved: {{.Postmortem}}</p>{{end}}
</article>
{{end}}{{end}}
`))

func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	resp, err := s.statusSnapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Rendered to a buffer first so a template error cannot leave a half page
	// behind a 200.
	var buf bytes.Buffer
	if err := statusPageTmpl.Execute(&buf, newStatusPageView(resp)); err != nil {
		s.fail(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", statusPageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=30")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
