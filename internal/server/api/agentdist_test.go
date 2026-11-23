package api

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/crx"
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

// The windowed agent a per-user Windows install starts at sign-in, and the MSI
// IT deploys, are served like the agents, and only when listed.
func TestTheWindowlessAgentAndTheMSIAreServed(t *testing.T) {
	dir := distDir(t, "dssone-agent-windows-amd64.exe", "dssone-agentw-windows-amd64.exe", "dssone-agent-windows-arm64.exe", "dssone-agentw-windows-arm64.exe", "DataspaceOneAgent-x64.msi")
	if err := os.WriteFile(filepath.Join(dir, "dssone-agentw-windows-386.exe"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := distServer(t, dir)
	for path, want := range map[string]int{
		"/downloads/agent/dssone-agentw-windows-amd64.exe": http.StatusOK,
		"/downloads/agent/DataspaceOneAgent-x64.msi":       http.StatusOK,
		"/downloads/agent/dssone-agent-windows-arm64.exe":  http.StatusOK,
		"/downloads/agent/dssone-agentw-windows-arm64.exe": http.StatusOK,
		"/downloads/agent/dssone-agentw-windows-386.exe":   http.StatusNotFound, // not in SHA256SUMS
		"/downloads/agent/DataspaceOneAgent.msi":           http.StatusNotFound,
		"/downloads/agent/dssone-agentw-linux-amd64":       http.StatusNotFound,
	} {
		if got := get(h, http.MethodGet, path).Code; got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
}

// Without root the Unix script installs for the user rather than refusing: the
// agent goes to ~/.local/bin and is told -user, both on a re-run's uninstall
// and on the install. Run for real against a fake agent that records its
// arguments.
func TestTheUnixScriptInstallsForTheUserWithoutRoot(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("the script picks the agent by platform; this test serves the linux-amd64 one")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root takes the system path")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	home := t.TempDir()
	record := filepath.Join(home, "calls")
	agent := "#!/bin/sh\necho \"$*\" >> '" + record + "'\n" +
		"if [ \"$1\" = uninstall ]; then echo \"keep=$DSSONE_KEEP_BROWSER\" >> '" + record + "'; fi\n"
	sum := sha256.Sum256([]byte(agent))
	dir := t.TempDir()
	const name = "dssone-agent-linux-amd64"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(agent), 0o644); err != nil {
		t.Fatal(err)
	}
	const hostName = "dssone-browser-host-linux-amd64"
	hostSum := sha256.Sum256([]byte("host"))
	if err := os.WriteFile(filepath.Join(dir, hostName), []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	sums := hex.EncodeToString(sum[:]) + "  " + name + "\n" + hex.EncodeToString(hostSum[:]) + "  " + hostName + "\n"
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	h, err := WithAgentDist(http.NotFoundHandler(), dir, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h

	script := filepath.Join(t.TempDir(), "install.sh")
	body := strings.NewReplacer("__ORIGIN__", srv.URL, "__EXTENSION_UPDATE_URL__", "").Replace(unixInstallScript)
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func() {
		cmd := exec.Command(sh, script, "dsone1.test-code")
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "installing for this user only") {
			t.Errorf("the script did not say it is installing for this user:\n%s", out)
		}
	}
	run()
	if _, err := os.Stat(filepath.Join(home, ".local", "bin", "dssone-agent")); err != nil {
		t.Fatalf("the agent is not in ~/.local/bin: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(home, ".local", "bin", "dssone-browser-host")); err != nil || string(got) != "host" {
		t.Fatalf("the browser host is not beside the agent: %q %v", got, err)
	}
	run() // a re-run uninstalls the user registration before replacing the file
	calls, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	// The re-run keeps the browser setup: taking the force-install policy
	// away between the two would make the browser remove the extension.
	want := "install dsone1.test-code -user\nuninstall -user\nkeep=1\ninstall dsone1.test-code -user\n"
	if string(calls) != want {
		t.Errorf("agent calls:\n%s\nwant:\n%s", calls, want)
	}

	// Automation can refuse the per-user fallback: without root it then fails
	// before downloading anything, rather than quietly installing for one user.
	cmd := exec.Command(sh, script, "dsone1.test-code")
	cmd.Env = append(os.Environ(), "HOME="+home, "DSSONE_REQUIRE_SYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "DSSONE_REQUIRE_SYSTEM") {
		t.Errorf("with DSSONE_REQUIRE_SYSTEM=1 and no root: err=%v\n%s", err, out)
	}
	if after, _ := os.ReadFile(record); string(after) != want {
		t.Errorf("the refused run still called the agent:\n%s", after)
	}
}

// The Unix script picks the agent by `uname -s`-`uname -m`. Run for real with a
// fake uname on the PATH and nothing listed in SHA256SUMS, so it stops at the
// checksum lookup having named the agent it chose (only a Windows agent is
// listed). ARM Linux reports aarch64
// (most distributions) or arm64 (some), and both take the linux-arm64 build.
func TestTheUnixScriptPicksTheAgentForThePlatform(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	srv := httptest.NewServer(nil)
	defer srv.Close()
	h, err := WithAgentDist(http.NotFoundHandler(), distDir(t, "dssone-agent-windows-amd64.exe"), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h

	script := filepath.Join(t.TempDir(), "install.sh")
	body := strings.ReplaceAll(unixInstallScript, "__ORIGIN__", srv.URL)
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ system, machine, want string }{
		{"Linux", "x86_64", "No checksum is published for dssone-agent-linux-amd64."},
		{"Linux", "aarch64", "No checksum is published for dssone-agent-linux-arm64."},
		{"Linux", "arm64", "No checksum is published for dssone-agent-linux-arm64."},
		{"Darwin", "arm64", "No checksum is published for dssone-agent-darwin-arm64."},
		{"Darwin", "x86_64", "No checksum is published for dssone-agent-darwin-amd64."},
		{"Linux", "armv7l", "No agent is published for Linux armv7l."},
	} {
		bin := t.TempDir()
		uname := "#!/bin/sh\ncase \"$1\" in -s) echo " + tc.system + " ;; -m) echo " + tc.machine + " ;; esac\n"
		if err := os.WriteFile(filepath.Join(bin, "uname"), []byte(uname), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, script, "dsone1.test-code")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Errorf("%s %s: err=%v, want %q in:\n%s", tc.system, tc.machine, err, tc.want, out)
		}
	}
}

// On an ARM64 machine PowerShell itself may run emulated, so its own
// $env:PROCESSOR_ARCHITECTURE can say AMD64 or x86. The script asks the
// registry for the machine's, takes the native arm64 agent, and falls back to
// the x64 one (emulated on Windows 11) where a server publishes no arm64 build.
// No PowerShell to run it here, so this checks the text.
func TestTheWindowsScriptPicksTheNativeArchitecture(t *testing.T) {
	s := windowsInstallScript
	for _, want := range []string{
		`'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE`,
		`'ARM64' { 'arm64' }`,
		`'AMD64' { 'amd64' }`,
		`'x86'   { '386' }`,
		`if (-not $file -and $arch -eq 'arm64') {`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("windows.ps1 lacks %q", want)
		}
	}
	// The arch is settled before anything downloads, and the fallback comes
	// before the "no checksum" refusal.
	if strings.Index(s, "$arch = switch") > strings.Index(s, "Get-Verified $name") {
		t.Error("the architecture is chosen after the download")
	}
	if strings.Index(s, "$arch -eq 'arm64'") > strings.Index(s, `No checksum is published for $name.`) {
		t.Error("the x64 fallback comes after the refusal")
	}
	// Every name the script can ask for is one the downloads serve.
	for _, arch := range []string{"amd64", "arm64", "386"} {
		for _, n := range []string{"dssone-agent-windows-" + arch + ".exe", "dssone-agentw-windows-" + arch + ".exe"} {
			if !agentFileRe.MatchString(n) {
				t.Errorf("agentFileRe refuses %s", n)
			}
		}
	}
}

// writeExtension adds a CRX3, signed with a key made for this test, to an
// agent-dist directory, and returns its bytes.
func writeExtension(t *testing.T, dir string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "manifest.json"),
		[]byte(`{"manifest_version":3,"name":"DSS ONE","version":"1.4.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	archive, err := crx.ZipDir(src)
	if err != nil {
		t.Fatal(err)
	}
	b, err := crx.Pack(archive, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ExtensionCRXName), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return b
}

// What a force-install policy points a browser at: an update manifest on the
// console's origin naming the package's own ID, version, download URL and
// hash, and the package itself, byte for byte.
func TestTheExtensionIsServedWithItsUpdateManifest(t *testing.T) {
	dir := distDir(t, "dssone-agent-linux-amd64")
	pkg := writeExtension(t, dir)
	h := distServer(t, dir)

	rec := get(h, http.MethodGet, "/downloads/extension/update.xml")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/xml") {
		t.Fatalf("update.xml: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var doc struct {
		XMLName xml.Name `xml:"http://www.google.com/update2/response gupdate"`
		App     struct {
			AppID string `xml:"appid,attr"`
			Check struct {
				Codebase string `xml:"codebase,attr"`
				Version  string `xml:"version,attr"`
				Hash     string `xml:"hash_sha256,attr"`
			} `xml:"updatecheck"`
		} `xml:"app"`
	}
	if err := xml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, rec.Body.String())
	}
	parsed, err := crx.Parse(pkg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pkg)
	if doc.App.AppID != parsed.ID || doc.App.Check.Version != "1.4.0" ||
		doc.App.Check.Codebase != "https://one.example.com/downloads/extension/dssone.crx" ||
		doc.App.Check.Hash != hex.EncodeToString(sum[:]) {
		t.Errorf("update.xml = %+v", doc.App)
	}

	rec = get(h, http.MethodGet, "/downloads/extension/dssone.crx")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-chrome-extension" ||
		!bytes.Equal(rec.Body.Bytes(), pkg) {
		t.Fatalf("dssone.crx: %d %q, %d bytes", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}
	if rec := get(h, http.MethodHead, "/downloads/extension/dssone.crx"); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD dssone.crx: %d, %d bytes", rec.Code, rec.Body.Len())
	}

	// Nothing else under the prefix, whatever is on disk.
	if err := os.WriteFile(filepath.Join(dir, "other.crx"), pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/downloads/extension/", "/downloads/extension/other.crx",
		"/downloads/extension/SHA256SUMS", "/downloads/extension/dssone-agent-linux-amd64", "/downloads/extension/update.xml/x"} {
		if rec := get(h, http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, rec.Code)
		}
	}
	if rec := get(h, http.MethodPost, "/downloads/extension/update.xml"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST update.xml = %d", rec.Code)
	}
	// Under /downloads/agent/ it is not an agent and is not served.
	if rec := get(h, http.MethodGet, "/downloads/agent/dssone.crx"); rec.Code != http.StatusNotFound {
		t.Errorf("/downloads/agent/dssone.crx = %d", rec.Code)
	}

	// The install scripts tell `install` where the update manifest is.
	for _, path := range []string{"/install/windows.ps1", "/install/unix.sh"} {
		body := get(h, http.MethodGet, path).Body.String()
		if !strings.Contains(body, "'https://one.example.com/downloads/extension/update.xml'") ||
			strings.Contains(body, "__EXTENSION_UPDATE_URL__") {
			t.Errorf("%s does not carry the update URL", path)
		}
		if !strings.Contains(body, "-extension-update-url") || !strings.Contains(body, "DSSONE_KEEP_BROWSER") {
			t.Errorf("%s does not pass the extension flags", path)
		}
	}
}

func TestNoExtensionMeansNoExtensionRoutesAndNoPolicy(t *testing.T) {
	h := distServer(t, distDir(t, "dssone-agent-linux-amd64"))
	for _, path := range []string{"/downloads/extension/update.xml", "/downloads/extension/dssone.crx"} {
		if rec := get(h, http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, rec.Code)
		}
	}
	body := get(h, http.MethodGet, "/install/unix.sh").Body.String()
	if !strings.Contains(body, "extension_update_url=''") {
		t.Error("with no extension the script still names an update manifest")
	}
	body = get(h, http.MethodGet, "/install/windows.ps1").Body.String()
	if !strings.Contains(body, "$extensionUpdateUrl = ''") {
		t.Error("with no extension the PowerShell script still names an update manifest")
	}
}

func TestABrokenExtensionFailsAtStart(t *testing.T) {
	dir := distDir(t, "dssone-agent-linux-amd64")
	pkg := writeExtension(t, dir)
	pkg[len(pkg)-10] ^= 0xff
	if err := os.WriteFile(filepath.Join(dir, ExtensionCRXName), pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WithAgentDist(http.NotFoundHandler(), dir, "https://one.example.com"); err == nil {
		t.Error("a CRX whose signature does not verify was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, ExtensionCRXName), []byte("PK\x03\x04 a zip, not a crx"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WithAgentDist(http.NotFoundHandler(), dir, "https://one.example.com"); err == nil {
		t.Error("a file that is not a CRX was accepted")
	}
}

// The native host is served like the agents, for each platform, when listed.
func TestTheBrowserHostIsServed(t *testing.T) {
	names := []string{"dssone-agent-linux-amd64", "dssone-browser-host-linux-amd64",
		"dssone-browser-host-darwin-arm64", "dssone-browser-host-windows-amd64.exe"}
	h := distServer(t, distDir(t, names...))
	for _, n := range names {
		if rec := get(h, http.MethodGet, "/downloads/agent/"+n); rec.Code != http.StatusOK || rec.Body.String() != "binary:"+n {
			t.Errorf("%s: %d", n, rec.Code)
		}
	}
	if rec := get(h, http.MethodGet, "/downloads/agent/dssone-browser-host-plan9-amd64"); rec.Code != http.StatusNotFound {
		t.Errorf("an unlisted name: %d", rec.Code)
	}
}

// The console offers the MSI's EXTENSION_UPDATE_URL only when the server
// serves an extension: a policy pointing at a 404 installs nothing.
func TestExtensionUpdateURLForNeedsAPackage(t *testing.T) {
	dir := distDir(t, "dssone-agent-linux-amd64")
	if got := ExtensionUpdateURLFor(dir, "https://one.example.com"); got != "" {
		t.Errorf("no package: %q", got)
	}
	writeExtension(t, dir)
	if got := ExtensionUpdateURLFor(dir, "https://one.example.com/"); got != "https://one.example.com/downloads/extension/update.xml" {
		t.Errorf("with a package: %q", got)
	}
	if got := ExtensionUpdateURLFor("", "https://one.example.com"); got != "" {
		t.Errorf("no dist dir: %q", got)
	}
}
