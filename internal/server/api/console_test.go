package api_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
)

// consoleDir builds a minimal dist tree the way `npm run build` would.
func consoleDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "index.html"),
		[]byte("<!doctype html><div id=root></div>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "index-abc123.js"),
		[]byte("console.log(1)"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A file that must never be served: the source map sibling is fine, but a
	// secret dropped into the directory by a bad Dockerfile is the case that
	// matters for the traversal test below.
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "outside.txt"),
		[]byte("do not serve"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func serveConsole(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()

	handler, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatalf("console handler: %v", err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestConsoleServesTheShell(t *testing.T) {
	rec := serveConsole(t, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "id=root") {
		t.Error("the page shell was not served")
	}
}

// TestDeepLinksResolveToTheShell: an analyst following a link to an incident
// must land in the console, not on a 404 from the file server.
func TestDeepLinksResolveToTheShell(t *testing.T) {
	for _, path := range []string{"/incidents", "/devices", "/policies", "/nested/route"} {
		rec := serveConsole(t, path)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "id=root") {
			t.Errorf("%s: did not serve the shell", path)
		}
	}
}

func TestHashedAssetsAreCachedForever(t *testing.T) {
	rec := serveConsole(t, "/assets/index-abc123.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if cache := rec.Header().Get("Cache-Control"); !strings.Contains(cache, "immutable") {
		t.Errorf("Cache-Control = %q, want immutable for a hashed asset", cache)
	}
}

// TestShellIsNeverCached: a deploy that leaves browsers pinned to an old bundle
// talking to a new API is a support incident nobody can reproduce.
func TestShellIsNeverCached(t *testing.T) {
	rec := serveConsole(t, "/")
	if cache := rec.Header().Get("Cache-Control"); !strings.Contains(cache, "no-cache") {
		t.Errorf("Cache-Control = %q, want no-cache for the shell", cache)
	}
}

// TestSecurityHeaders: this origin holds a session cookie and renders strings an
// attacker can influence -- file paths and document names come straight off an
// endpoint.
func TestSecurityHeaders(t *testing.T) {
	rec := serveConsole(t, "/")

	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
	} {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP is missing %q: %s", directive, csp)
		}
	}
	if strings.Contains(csp, "unsafe-eval") {
		t.Error("CSP permits eval")
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Error("CSP permits inline script, which defeats most of its purpose")
	}

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got == "" {
		t.Error("no Referrer-Policy")
	}
}

// TestPathTraversalDoesNotEscapeTheRoot: the request path is attacker
// controlled, and the console directory sits inside a container image next to
// things that are not for serving.
func TestPathTraversalDoesNotEscapeTheRoot(t *testing.T) {
	for _, path := range []string{
		"/../outside.txt",
		"/assets/../../outside.txt",
		"/%2e%2e/outside.txt",
	} {
		rec := serveConsole(t, path)
		if strings.Contains(rec.Body.String(), "do not serve") {
			t.Errorf("%s escaped the console root", path)
		}
	}
}

func TestConsoleHandlerRejectsAMissingDirectory(t *testing.T) {
	if _, err := api.ConsoleHandler(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("a missing console directory was accepted")
	}
}

// TestTheAPIOwnsItsPrefixesBesideTheConsole: with the console served from the
// same origin, the API's paths must reach the API. SCIM once fell through to
// the page shell, so an identity provider got HTML with a 200 for every call.
func TestTheAPIOwnsItsPrefixesBesideTheConsole(t *testing.T) {
	console, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	apiHit := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := api.WithConsole(apiHit, console)
	for _, path := range []string{"/api/v1/incidents", "/scim/v2/Users", "/scim/v2/ServiceProviderConfig", "/healthz", "/readyz", "/public/status"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusTeapot {
			t.Errorf("%s went to the console (%d), not the API", path, rec.Code)
		}
	}
	for _, path := range []string{"/", "/incidents/42", "/developers"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "id=root") {
			t.Errorf("%s = %d, want the console shell", path, rec.Code)
		}
	}
}

// siteDir builds a minimal static website: a home page, one inner page, an
// asset, a 404 page and a directory with no index page.
func siteDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"index.html":         "<!doctype html><h1>site home</h1>",
		"pricing/index.html": "<!doctype html><h1>site pricing</h1>",
		"assets/site.js":     "/* site */",
		"404.html":           "<!doctype html><h1>site not found</h1>",
		"assets/img/a.png":   "png",
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mountedAtApp(t *testing.T, withSite bool) http.Handler {
	t.Helper()
	console, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var site http.Handler
	if withSite {
		if site, err = api.SiteHandler(siteDir(t)); err != nil {
			t.Fatal(err)
		}
	}
	apiHit := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	return api.WithConsoleAt(apiHit, console, site, "/app")
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestConsoleUnderAPathBesideAWebsite(t *testing.T) {
	h := mountedAtApp(t, true)

	// The API keeps its root prefixes.
	for _, path := range []string{"/api/v1/session", "/scim/v2/Users", "/healthz", "/readyz", "/public/status"} {
		if rec := get(h, path); rec.Code != http.StatusTeapot {
			t.Errorf("%s = %d, want the API", path, rec.Code)
		}
	}
	// The console owns /app/..., deep links included, and its assets.
	for _, path := range []string{"/app/", "/app/incidents/42", "/app/signup"} {
		rec := get(h, path)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "id=root") {
			t.Errorf("%s = %d, want the console shell", path, rec.Code)
		}
	}
	if rec := get(h, "/app/assets/index-abc123.js"); rec.Code != http.StatusOK || rec.Body.String() != "console.log(1)" {
		t.Errorf("console asset = %d %q", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/app"); rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/app/" {
		t.Errorf("/app = %d to %q, want a redirect to /app/", rec.Code, rec.Header().Get("Location"))
	}
	// The website owns the root.
	for path, want := range map[string]string{"/": "site home", "/pricing/": "site pricing", "/assets/site.js": "/* site */"} {
		if rec := get(h, path); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s = %d %q, want %q", path, rec.Code, rec.Body.String(), want)
		}
	}
}

func TestWebsiteNotFoundAndNoListings(t *testing.T) {
	h := mountedAtApp(t, true)
	// An unknown path, a directory with no index page, and a traversal attempt
	// all get the site's 404 page with a 404, never a listing or a file
	// outside the root.
	for _, path := range []string{"/nope", "/assets/", "/assets/img/"} {
		rec := get(h, path)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "site not found") {
			t.Errorf("%s = %d %q, want the 404 page", path, rec.Code, rec.Body.String())
		}
	}
	// Straight to the handler: the mux would clean the path first.
	dir := siteDir(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "outside.txt"), []byte("do not serve"), 0o600); err != nil {
		t.Fatal(err)
	}
	site, err := api.SiteHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	trav := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "/../outside.txt"
	site.ServeHTTP(trav, req)
	if strings.Contains(trav.Body.String(), "do not serve") {
		t.Fatalf("traversal served a file outside the site root")
	}
	rec := get(h, "/")
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("website CSP = %q, want frame-ancestors 'none'", csp)
	}
}

func TestConsoleUnderAPathWithoutAWebsiteRedirectsTheRoot(t *testing.T) {
	h := mountedAtApp(t, false)
	if rec := get(h, "/"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/app/" {
		t.Errorf("/ = %d to %q, want a redirect to the console", rec.Code, rec.Header().Get("Location"))
	}
}

func TestWithConsoleAtAnEmptyPathIsWithConsole(t *testing.T) {
	console, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	h := api.WithConsoleAt(http.NotFoundHandler(), console, nil, "")
	if rec := get(h, "/incidents/1"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "id=root") {
		t.Errorf("/incidents/1 = %d, want the console at the root", rec.Code)
	}
}
