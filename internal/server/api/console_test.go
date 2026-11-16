package api_test

import (
	"bytes"
	"compress/gzip"
	"io"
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

// A missing file answered 200 with the shell: a stale script name "loaded"
// HTML, /favicon.ico was a web page, /robots.txt was not a robots file.
func TestAMissingFileIs404NotTheShell(t *testing.T) {
	for _, path := range []string{"/assets/gone-abc123.js", "/favicon.ico", "/robots.txt"} {
		rec := serveConsole(t, path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "id=root") {
			t.Errorf("%s: answered with the shell", path)
		}
	}
}

func serveConsoleWith(t *testing.T, dir, path, acceptEncoding string) *httptest.ResponseRecorder {
	t.Helper()
	handler, err := api.ConsoleHandler(dir)
	if err != nil {
		t.Fatalf("console handler: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// The 790 KB bundle went out uncompressed. Compressed when the client asks,
// identical when decoded, plain when it does not -- and never for a file too
// small to be worth it.
func TestTextAssetsAreServedCompressed(t *testing.T) {
	dir := consoleDir(t)
	big := strings.Repeat("function f(){return 1}\n", 400)
	if err := os.WriteFile(filepath.Join(dir, "assets", "big-abc.js"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := serveConsoleWith(t, dir, "/assets/big-abc.js", "gzip, br")
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Error("a response that depends on Accept-Encoding must say Vary: Accept-Encoding")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("Content-Type = %q, want JavaScript", ct)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Error("the compressed asset lost its immutable cache header")
	}
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("not valid gzip: %v", err)
	}
	got, _ := io.ReadAll(zr)
	if string(got) != big {
		t.Error("decoded body differs from the file")
	}
	if rec.Body.Len() >= len(big)/4 {
		t.Errorf("compressed %d bytes to %d: barely compressed", len(big), rec.Body.Len())
	}

	plain := serveConsoleWith(t, dir, "/assets/big-abc.js", "")
	if plain.Header().Get("Content-Encoding") != "" || plain.Body.String() != big {
		t.Error("a client that did not ask for gzip must get the file as it is")
	}
	refused := serveConsoleWith(t, dir, "/assets/big-abc.js", "gzip;q=0")
	if refused.Header().Get("Content-Encoding") != "" {
		t.Error("gzip;q=0 means no gzip")
	}
	small := serveConsoleWith(t, dir, "/assets/index-abc123.js", "gzip")
	if small.Header().Get("Content-Encoding") != "" {
		t.Error("a 14-byte file is not worth compressing")
	}
}
