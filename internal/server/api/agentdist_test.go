package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// distDir makes a directory the way scripts/build-release.sh leaves one: the
// binaries and a SHA256SUMS that lists them.
func distDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("binary:"+n), 0o644); err != nil {
			t.Fatal(err)
		}
		sums.WriteString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  " + n + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func distServer(t *testing.T, dir string) http.Handler {
	t.Helper()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "console")
	})
	h, err := WithAgentDist(next, dir, "https://one.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(h http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestTheInstallScriptsDownloadFromTheConsoleOrigin(t *testing.T) {
	h := distServer(t, distDir(t, "dssone-agent-linux-amd64"))
	for _, path := range []string{"/install/windows.ps1", "/install/unix.sh"} {
		rec := get(h, http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "https://one.example.com") || strings.Contains(body, "__ORIGIN__") {
			t.Errorf("%s did not get the origin filled in:\n%s", path, body)
		}
		// A script that runs what it downloaded without checking it is the
		// whole risk of a piped install.
		if !strings.Contains(body, "SHA256SUMS") || !strings.Contains(strings.ToLower(body), "checksum mismatch") {
			t.Errorf("%s does not verify what it downloads", path)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s served as %q; a browser must show it, not run it", path, ct)
		}
	}
}

func TestOnlyTheListedAgentsAreServed(t *testing.T) {
	dir := distDir(t, "dssone-agent-linux-amd64", "dssone-agent-windows-amd64.exe")
	// Present on disk, absent from SHA256SUMS: not served.
	if err := os.WriteFile(filepath.Join(dir, "dssone-agent-linux-arm64"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("no"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := distServer(t, dir)

	for path, want := range map[string]int{
		"/downloads/agent/dssone-agent-linux-amd64":       http.StatusOK,
		"/downloads/agent/dssone-agent-windows-amd64.exe": http.StatusOK,
		"/downloads/agent/SHA256SUMS":                     http.StatusOK,
		"/downloads/agent/dssone-agent-linux-arm64":       http.StatusNotFound,
		"/downloads/agent/secret.txt":                     http.StatusNotFound,
		"/downloads/agent/":                               http.StatusNotFound,
	} {
		if got := get(h, http.MethodGet, path).Code; got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
	// A traversal is cleaned by the router into a redirect to a path outside the
	// downloads, never into the file.
	rec := get(h, http.MethodGet, "/downloads/agent/../secret.txt")
	if rec.Code == http.StatusOK || rec.Body.String() == "no" {
		t.Errorf("a traversal returned %d %q", rec.Code, rec.Body.String())
	}
	if body := get(h, http.MethodGet, "/downloads/agent/dssone-agent-linux-amd64").Body.String(); body != "binary:dssone-agent-linux-amd64" {
		t.Errorf("served %q", body)
	}
}

func TestEverythingElseGoesToTheConsole(t *testing.T) {
	h := distServer(t, distDir(t, "dssone-agent-linux-amd64"))
	if body := get(h, http.MethodGet, "/app/").Body.String(); body != "console" {
		t.Errorf("/app/ = %q, want the console's handler", body)
	}
}

func TestTheDownloadsTakeNoWrites(t *testing.T) {
	h := distServer(t, distDir(t, "dssone-agent-linux-amd64"))
	for _, path := range []string{"/install/unix.sh", "/downloads/agent/SHA256SUMS", "/downloads/agent/dssone-agent-linux-amd64"} {
		if got := get(h, http.MethodPost, path).Code; got != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", path, got)
		}
	}
}

func TestADownloadSetThatCannotWorkFailsAtStart(t *testing.T) {
	next := http.NotFoundHandler()
	missing := t.TempDir() // no SHA256SUMS
	if _, err := WithAgentDist(next, missing, "https://one.example.com"); err == nil {
		t.Error("a directory with no SHA256SUMS was accepted")
	}

	// SHA256SUMS names a binary that is not there: every install would fail at
	// the download.
	dir := distDir(t, "dssone-agent-linux-amd64")
	if err := os.Remove(filepath.Join(dir, "dssone-agent-linux-amd64")); err != nil {
		t.Fatal(err)
	}
	if _, err := WithAgentDist(next, dir, "https://one.example.com"); err == nil {
		t.Error("SHA256SUMS naming a missing binary was accepted")
	}

	// Sums that list no agents (a server-only build directory).
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "SHA256SUMS"), []byte("00  dssone-server-linux-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WithAgentDist(next, empty, "https://one.example.com"); err == nil {
		t.Error("a directory with no agent binaries was accepted")
	}
}

func TestTheOriginCannotBreakOutOfTheScript(t *testing.T) {
	dir := distDir(t, "dssone-agent-linux-amd64")
	for _, bad := range []string{
		"", "one.example.com", "https://one.example.com/app",
		"https://one.example.com'; rm -rf /; '", `https://x"y.com`, "https://one.example.com?x=1",
	} {
		if _, err := WithAgentDist(http.NotFoundHandler(), dir, bad); err == nil {
			t.Errorf("origin %q was accepted", bad)
		}
	}
}

func TestInstallCommandOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://one.example.com":      "https://one.example.com",
		"https://one.example.com/":     "https://one.example.com",
		"https://one.example.com:8443": "https://one.example.com:8443",
		"https://one.example.com/app":  "",
		"":                             "",
		"one.example.com":              "",
		"https://one.example.com/a'b":  "",
	} {
		if got := InstallCommandOrigin(in); got != want {
			t.Errorf("InstallCommandOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

// The scripts are only text to the Go compiler, so a typo in one would ship. sh
// can at least parse the Unix one.
func TestTheUnixScriptParses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script := filepath.Join(t.TempDir(), "install.sh")
	body := strings.ReplaceAll(unixInstallScript, "__ORIGIN__", "https://one.example.com")
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sh, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
}
