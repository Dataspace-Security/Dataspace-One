package api

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/telemetry"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}

	// ?range=24h|7d|30d widens the event figures and adds the trend. Without
	// it the response is exactly what it always was, field for field: the
	// wall display and anything scripted against this endpoint keep working.
	if raw := r.URL.Query().Get("range"); raw != "" {
		rng, ok := store.ParseSummaryRange(raw)
		if !ok {
			writeError(w, r, http.StatusBadRequest, "range must be one of 24h, 7d, 30d")
			return
		}
		summary, err := s.db.GetSummaryRange(r.Context(), tenantID, time.Now(), rng)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, summary)
		return
	}

	summary, err := s.db.GetSummary(r.Context(), tenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, summary)
}

// apiPrefixes are the paths the API owns when the console shares its origin.
// Everything else is the console's, so its router can resolve deep links. A
// new top-level API path that is missing here is served the page shell with
// a 200 -- which a script reads as success.
var apiPrefixes = []string{"/api/", "/scim/", "/healthz", "/readyz", "/public/status", "/public/trust", "/public/trust/", "/notice/",
	// gaps-p8 (GC3): emailed report-pack links.
	"/public/report-packs/",
	// Reports (PRD 19): emailed and shared report links.
	"/public/reports/"}

// WithConsole puts the API and the built console on one origin.
func WithConsole(apiHandler, console http.Handler) http.Handler {
	mux := http.NewServeMux()
	for _, p := range apiPrefixes {
		mux.Handle(p, apiHandler)
	}
	mux.Handle("/", console)
	return mux
}

// ConsoleHandler serves the built console with a single-page-app fallback.
//
// The security headers matter more than the file serving. This origin holds a
// session cookie for a security console and renders attacker-influenced strings
// (file paths, document names, usernames), so the content security policy is
// the difference between a stored-XSS bug and a stored-XSS incident.
// WithConsoleAt is WithConsole for a console mounted under prefix (for example
// "/app") instead of at the root, so the root of the same origin can serve a
// website: site, when non-nil. Without a site the root redirects to the
// console. The API keeps its prefixes at the root either way, so the console's
// absolute /api/ calls and the OIDC redirect URI are unchanged.
//
// prefix must start with "/" and not end with one; an empty prefix is
// WithConsole, which has no room for a site.
func WithConsoleAt(apiHandler, console, site http.Handler, prefix string) http.Handler {
	if prefix == "" {
		return WithConsole(apiHandler, console)
	}
	mux := http.NewServeMux()
	for _, p := range apiPrefixes {
		mux.Handle(p, apiHandler)
	}
	mux.Handle(prefix+"/", http.StripPrefix(prefix, console))
	mux.Handle(prefix, http.RedirectHandler(prefix+"/", http.StatusMovedPermanently))
	if site != nil {
		mux.Handle("/", site)
	} else {
		mux.Handle("/", http.RedirectHandler(prefix+"/", http.StatusFound))
	}
	return mux
}

// SiteHandler serves a static website from dir: "/x/" is x/index.html, a file
// is itself, and anything else is dir/404.html with a 404. Directories are
// never listed.
func SiteHandler(dir string) (http.Handler, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		if err == nil {
			err = fmt.Errorf("%s is not a directory", root)
		}
		return nil, err
	}
	fileServer := http.FileServer(http.Dir(root))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSiteSecurityHeaders(w)
		clean := filepath.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
		target := filepath.Join(root, clean)
		info, err := os.Stat(target) // #nosec G703 -- the request path is cleaned against "/" first, so it cannot leave the console root
		if err == nil && info.IsDir() {
			// Only a directory with an index page is a page.
			_, err = os.Stat(filepath.Join(target, "index.html")) // #nosec G703 -- the request path is cleaned against "/" first, so it cannot leave the console root
		}
		if err != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusNotFound)
			if page, err := os.ReadFile(filepath.Join(root, "404.html")); err == nil {
				_, _ = w.Write(page)
			}
			return
		}
		// Pages revalidate so a deploy shows at once; the files they load
		// (styles, scripts, fonts, images) may be kept for an hour.
		if info, err := os.Stat(target); err == nil && !info.IsDir() && !strings.HasSuffix(clean, ".html") { // #nosec G703 -- the request path is cleaned against "/" first, so it cannot leave the console root
			w.Header().Set("Cache-Control", "public, max-age=3600")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	}), nil
}

// setSiteSecurityHeaders is setSecurityHeaders for the static website. It is
// looser in two places only: the site's pages carry one small inline script
// (the theme switch, run before paint) and its contact form posts to mailto:.
func setSiteSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", strings.Join([]string{
		"default-src 'self'",
		"script-src 'self' 'unsafe-inline'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self' mailto:",
		"frame-ancestors 'none'",
	}, "; "))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
}

func ConsoleHandler(dir string) (http.Handler, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil, err
	}

	fileServer := http.FileServer(http.Dir(root))
	gz := &gzipCache{files: map[string]gzipEntry{}}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)

		clean := filepath.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
		target := filepath.Join(root, clean)

		if clean == "/index.html" {
			serveConsoleShell(w, root)
			return
		}

		if info, err := os.Stat(target); err == nil && !info.IsDir() { // #nosec G703 -- the request path is cleaned against "/" first, so it cannot leave the console root
			// Hashed asset filenames are immutable; index.html must never be
			// cached, or a deploy leaves browsers pinned to an old bundle
			// talking to a new API.
			if strings.HasPrefix(clean, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			if gz.serve(w, r, target, clean, info) {
				return
			}
			fileServer.ServeHTTP(w, r)
			return
		}

		// A path with a file extension that is not a file is a missing file,
		// not a client-side route: no route here has a dot in it. Answering it
		// with the shell (200, text/html) made a stale bundle name, a missing
		// favicon and /robots.txt all look like pages -- a script tag that
		// "loaded" HTML, and a robots file that was a web page.
		if path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}

		// Any other path is a client-side route: serve the shell and let the
		// console router resolve it. A deep link to an incident has to work.
		serveConsoleShell(w, root)
	}), nil
}

// serveConsoleShell sends index.html, inserting the telemetry script when
// this process has a Sentry DSN. The script is same-origin, so the console's
// script-src 'self' policy already allows it.
func serveConsoleShell(w http.ResponseWriter, root string) {
	index, err := fs.ReadFile(os.DirFS(root), "index.html")
	if err != nil {
		http.Error(w, "console is not built", http.StatusNotFound)
		return
	}
	if tag := telemetry.BrowserScriptTag(); tag != "" {
		index = bytes.Replace(index, []byte("<script"), []byte(tag+"\n<script"), 1)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(index)
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	// No inline script, no eval, no plugins, and nothing may frame us. The
	// console is a Vite build with external modules, so it needs none of them.
	h.Set("Content-Security-Policy", strings.Join([]string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'", // styled-jsx-free, but React sets style attributes
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	}, "; "))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
}

// gzipCache serves the console's text assets compressed, once each.
//
// The main bundle is ~790 KB of JavaScript and went out as-is: on a slow link
// the console was a blank page for twenty seconds. Compressing on every
// request would trade that for CPU, and the files only change when the
// console is rebuilt, so each is compressed the first time it is asked for
// and kept until its modification time changes.
type gzipCache struct {
	mu    sync.Mutex
	files map[string]gzipEntry
}

type gzipEntry struct {
	modTime time.Time
	size    int64
	body    []byte
}

// gzipTypes are the extensions worth compressing: text. Fonts and images are
// already compressed.
var gzipTypes = map[string]bool{
	".js": true, ".css": true, ".html": true, ".json": true, ".svg": true,
	".map": true, ".txt": true,
}

// serve writes the compressed file and reports true, or reports false and
// leaves the request to the plain file server: the client did not ask for
// gzip, the file is not text or is tiny, or the request is a range request.
func (c *gzipCache) serve(w http.ResponseWriter, r *http.Request, target, clean string, info fs.FileInfo) bool {
	ext := path.Ext(clean)
	if !gzipTypes[ext] || info.Size() < 1024 {
		return false
	}
	// The answer depends on the request header, whichever way it goes.
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Method != http.MethodGet || r.Header.Get("Range") != "" ||
		!acceptsGzip(r.Header.Get("Accept-Encoding")) {
		return false
	}

	c.mu.Lock()
	e, ok := c.files[target]
	c.mu.Unlock()
	if !ok || !e.modTime.Equal(info.ModTime()) || e.size != info.Size() {
		raw, err := os.ReadFile(target) // #nosec G703 -- the request path is cleaned against "/" first, so it cannot leave the console root
		if err != nil {
			return false
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(raw); err != nil || zw.Close() != nil {
			return false
		}
		e = gzipEntry{modTime: info.ModTime(), size: info.Size(), body: buf.Bytes()}
		c.mu.Lock()
		c.files[target] = e
		c.mu.Unlock()
	}

	h := w.Header()
	if ct := mime.TypeByExtension(ext); ct != "" {
		h.Set("Content-Type", ct)
	}
	h.Set("Content-Encoding", "gzip")
	h.Set("Content-Length", strconv.Itoa(len(e.body)))
	_, _ = w.Write(e.body)
	return true
}

// acceptsGzip reports whether an Accept-Encoding header lists gzip with a
// non-zero quality.
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		q = strings.TrimSpace(q)
		return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
	}
	return false
}
