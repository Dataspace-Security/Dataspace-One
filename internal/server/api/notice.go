package api

import (
	"bytes"
	"errors"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The employee transparency notice: "What DSS ONE records on this device".
//
// A plain-language page an employee opens without a console account, linked
// from the browser extension's block panel and from the agent install docs.
// It says what is recorded (policy events only), what is never collected,
// how long it is kept, and whom to ask. The tenant adds a contact address
// and a short paragraph; everything else is the product's own text, so no
// tenant can publish a notice that claims less is recorded than is.
//
// # What the public page may reveal
//
// GET /notice/<slug> has no session, so it must not be an oracle for which
// workspaces exist. A slug is not secret -- it is in the workspace's sign-in
// address and /api/v1/auth/methods already answers for it -- but this page
// adds nothing to that: an unknown slug, a deleted workspace and a workspace
// that has not published its notice all get the same generic notice, with
// the same status and headers. Only a workspace that chose to publish is
// named, and then only its display name, its contact address, its own text
// and its retention windows. No user, device or event is read.
//
// (The enrolment code, contrary to a common assumption, does not carry the
// slug: it is the agent listener's address and the token. See
// internal/enrolcode.)

// noticeCacheTTL is how long a rendered notice is served from memory. Short
// enough that a change in Settings shows within minutes; long enough that a
// company of thousands opening the link on the same morning costs a handful
// of database reads.
const noticeCacheTTL = 5 * time.Minute

// noticeCacheMax caps the cache. Only published notices are cached, so the
// number of distinct entries is bounded by the number of workspaces that
// published one, not by what an attacker types.
const noticeCacheMax = 2000

const (
	noticeRateLimitWindow = 5 * time.Minute
	noticeRateLimitMax    = 300
)

var noticeSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const noticeExtraTextMax = 1000

type noticeCacheEntry struct {
	body    []byte
	expires time.Time
}

type noticeCache struct {
	mu      sync.Mutex
	entries map[string]noticeCacheEntry
}

func (c *noticeCache) get(slug string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[slug]
	if !ok || now.After(e.expires) {
		return nil, false
	}
	return e.body, true
}

func (c *noticeCache) put(slug string, body []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]noticeCacheEntry{}
	}
	if len(c.entries) >= noticeCacheMax {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= noticeCacheMax {
			return
		}
	}
	c.entries[slug] = noticeCacheEntry{body: body, expires: now.Add(noticeCacheTTL)}
}

func (c *noticeCache) forget(slug string) {
	c.mu.Lock()
	delete(c.entries, slug)
	c.mu.Unlock()
}

// publicNotices is shared by every Server in the process; a test builds
// several, and a stale entry from one must not answer for another, so keys
// are only ever slugs of the database each Server reads -- and settings
// changes evict their own slug.
var publicNotices = &noticeCache{}

// --- Settings -------------------------------------------------------------------

type noticeResponse struct {
	store.NoticeSettings
	URL  string `json:"url"`
	Slug string `json:"slug"`
}

func (s *Server) noticeResponseFor(r *http.Request, settings store.NoticeSettings, slug string) noticeResponse {
	path := "/notice/" + url.PathEscape(slug)
	if origin := bundle.OriginOf(s.consoleBase); origin != "" {
		path = origin + path
	}
	return noticeResponse{NoticeSettings: settings, URL: path, Slug: slug}
}

// handleGetNotice returns the tenant's notice settings and where the notice
// is served. Readable by every role: it describes what employees are told.
func (s *Server) handleGetNotice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner", "admin", "analyst", "auditor")
	if !ok {
		return
	}
	settings, err := s.db.NoticeSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, s.noticeResponseFor(r, settings, tenant.Slug))
}

// handleSetNotice publishes, withdraws or edits the notice. Owner or admin,
// audited: it is what the organisation tells its employees.
func (s *Server) handleSetNotice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Published    bool   `json:"published"`
		ContactEmail string `json:"contact_email"`
		ExtraText    string `json:"extra_text"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	contact := strings.ToLower(strings.TrimSpace(req.ContactEmail))
	if contact != "" {
		parsed, err := mail.ParseAddress(contact)
		if err != nil || parsed.Address != contact || len(contact) > 320 {
			writeError(w, r, http.StatusBadRequest, "contact_email is not an email address")
			return
		}
	}
	extra := strings.TrimSpace(req.ExtraText)
	if len([]rune(extra)) > noticeExtraTextMax {
		writeError(w, r, http.StatusBadRequest, "extra_text is at most 1000 characters")
		return
	}
	before, err := s.db.NoticeSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	after := store.NoticeSettings{Published: req.Published, ContactEmail: contact, ExtraText: extra}
	if err := s.db.SetNoticeSettings(r.Context(), p.TenantID, after, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	publicNotices.forget(tenant.Slug)
	s.auditOn(r, p, "notice.update", "tenant", p.TenantID.String(), map[string]any{
		"published":     map[string]bool{"from": before.Published, "to": after.Published},
		"contact_email": map[string]string{"from": before.ContactEmail, "to": after.ContactEmail},
		"text_changed":  before.ExtraText != after.ExtraText,
	})
	// gaps-p8 (GC10): a publish that changes what employees are told is a
	// new immutable version.
	if v, created, err := s.db.RecordNoticeVersionIfChanged(r.Context(), p.TenantID, after, &by, p.Email, time.Now()); err != nil {
		s.log.Warn("could not record notice version", "err", err)
	} else if created {
		s.auditOn(r, p, "notice.publish", "notice_version", strconv.Itoa(v.Version), map[string]any{
			"version": v.Version,
		})
	}
	saved, err := s.db.NoticeSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, s.noticeResponseFor(r, saved, tenant.Slug))
}

// --- The public page ------------------------------------------------------------

type noticeView struct {
	// Organisation is the workspace's display name, or "" for the generic
	// notice.
	Organisation string
	Contact      string
	ExtraText    string
	EventDays    int
	EvidenceDays int
	IncidentDays int
	// Generic marks the product-wide notice served for any slug that has
	// not published one.
	Generic bool
}

// handlePublicNotice serves GET /notice/{slug}.
func (s *Server) handlePublicNotice(w http.ResponseWriter, r *http.Request) {
	slug := strings.ToLower(r.PathValue("slug"))
	now := time.Now()

	if body, ok := publicNotices.get(slug, now); ok && noticeSlugRE.MatchString(slug) {
		writeNotice(w, body)
		return
	}

	view := genericNoticeView()
	if noticeSlugRE.MatchString(slug) {
		// Rate-limited per address on the database path only: the cache
		// serves a company's whole workforce, and what the limit is for --
		// walking slugs -- never hits the cache.
		if !s.checkOTPRateLimit(w, r, "notice:", noticeRateLimitWindow, noticeRateLimitMax) {
			return
		}
		pub, err := s.db.PublicNoticeBySlug(r.Context(), slug)
		switch {
		case err == nil:
			view = s.publishedNoticeView(r, pub)
		case errors.Is(err, store.ErrNoPublicNotice):
		default:
			// A database error answers with the generic notice rather than
			// a 500 that would distinguish this slug from an unknown one.
			s.log.Warn("public notice lookup failed", "err", err)
		}
	}

	var buf bytes.Buffer
	if err := noticeTmpl.Execute(&buf, view); err != nil {
		s.log.Error("render public notice", "err", err)
		writeError(w, r, http.StatusInternalServerError, "could not render the notice")
		return
	}
	if !view.Generic {
		publicNotices.put(slug, buf.Bytes(), now)
	}
	writeNotice(w, buf.Bytes())
}

func writeNotice(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", statusPageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	// Public, and the same for everyone who opens it: a proxy or the
	// browser may keep it for the same five minutes the server does.
	h.Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func genericNoticeView() noticeView {
	d := retention.Defaults
	return noticeView{Generic: true, EventDays: d.EventDays, EvidenceDays: d.EvidenceDays, IncidentDays: d.IncidentDays}
}

func (s *Server) publishedNoticeView(r *http.Request, pub store.PublicNotice) noticeView {
	settings := retention.Defaults
	if pub.Retention != nil {
		settings = *pub.Retention
	}
	// What actually applies: the plan may keep less than the setting says.
	settings = retention.CapToPlan(settings, billing.TenantRetentionCap(r.Context(), s.db, pub.TenantID))
	return noticeView{
		Organisation: pub.TenantName,
		Contact:      pub.Notice.ContactEmail,
		ExtraText:    pub.Notice.ExtraText,
		EventDays:    settings.EventDays,
		EvidenceDays: settings.EvidenceDays,
		IncidentDays: settings.IncidentDays,
	}
}

var noticeTmpl = template.Must(template.New("notice").Funcs(template.FuncMap{
	"years": func(days int) string {
		if days >= 365 && days%365 == 0 {
			if days == 365 {
				return "1 year"
			}
			return strconv.Itoa(days/365) + " years"
		}
		return strconv.Itoa(days) + " days"
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>What DSS ONE records on this device</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#fff;color:#111;line-height:1.6}
main{max-width:44rem;margin:0 auto;padding:1.5rem 1rem 3rem}
h1{font-size:1.6rem;line-height:1.25;margin:.5rem 0 1rem}
h2{font-size:1.15rem;margin:2rem 0 .5rem}
.org{color:#444;margin:0}
ul{padding-left:1.25rem}
li{margin:.25rem 0}
.box{border:1px solid #767676;border-radius:.5rem;padding:1rem;margin:1rem 0}
.own{white-space:pre-line}
footer{color:#444;font-size:.9rem;margin-top:2.5rem}
</style>
</head>
<body>
<main>
{{if .Organisation}}<p class="org">{{.Organisation}}</p>{{end}}
<h1>What DSS ONE records on this device</h1>
<p>{{if .Organisation}}{{.Organisation}} uses{{else}}Your organisation uses{{end}} DSS ONE to stop sensitive information &mdash; customer records, card and Aadhaar numbers, confidential documents &mdash; from leaving by mistake. It is a data-protection tool, not a way of watching you work. This page explains exactly what it records.</p>

<h2>What is recorded</h2>
<p>DSS ONE records <strong>policy events</strong> only: a moment when something you did matched one of your organisation's data-protection rules. Each event records:</p>
<ul>
<li>which policy it matched, and whether the action was allowed, warned about or stopped;</li>
<li>the kinds of data found (for example &ldquo;PAN number&rdquo; or &ldquo;customer list&rdquo;) and how many;</li>
<li>a short masked snippet around a match, so a reviewer can tell a real match from a false one &mdash; the sensitive value itself is masked;</li>
<li>the channel (a website upload, an email, a USB drive, a printer, the clipboard) and the destination (a website's domain, an email recipient's domain, a device);</li>
<li>the file name, the time, the device, and the user name signed in to it.</li>
</ul>
<p>If nothing you do matches a policy, nothing about it is recorded.</p>

<h2>What is never collected</h2>
<ul>
<li>screenshots or recordings of your screen;</li>
<li>keystrokes;</li>
<li>your browsing history &mdash; only the destination of an action that matched a policy;</li>
<li>your location;</li>
<li>lists of the programs or processes you run.</li>
</ul>
<p>File contents are checked on your device and are not sent in normal operation: an event records the detector that matched, a count, and the file's name and type. Two separate features can move a file's contents &mdash; when an administrator retrieves a specific file from a device, and a remote-support session &mdash; and both are off by default and on the audit log.</p>

<h2>How long it is kept</h2>
<ul>
<li>Policy events: {{years .EventDays}}, then deleted.</li>
<li>The masked snippets: {{years .EvidenceDays}}, then deleted (the event record stays until its own time is up).</li>
<li>Incidents opened from events, and the notes on them: {{years .IncidentDays}}.</li>
</ul>
<p>Who looked at what is itself recorded in an audit log that cannot be edited.</p>

<h2>Your rights and whom to contact</h2>
<p>You can ask what has been recorded about you, ask for it to be corrected or erased where the law allows, and report a block you think was wrong (the &ldquo;Report as false positive&rdquo; button on the message). {{if .Contact}}Write to <a href="mailto:{{.Contact}}">{{.Contact}}</a>.{{else}}Ask your IT or security team.{{end}}</p>

{{if .ExtraText}}<div class="box"><h2 style="margin-top:0">A note from {{.Organisation}}</h2><p class="own">{{.ExtraText}}</p></div>{{end}}

<footer>{{if .Generic}}This is the standard DSS ONE notice. Your organisation may publish its own version with a contact address.{{else}}Published by {{.Organisation}} with DSS ONE.{{end}}</footer>
</main>
</body>
</html>
`))
