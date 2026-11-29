package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/installers"
)

// installerDist is an agent folder as the release workflow leaves one: raw
// binaries, packaged installers, apt/yum metadata, an optional SIGNATURES, the
// manifest, and a SHA256SUMS over all of it with real hashes.
func installerDist(t *testing.T, files map[string]string, signatures string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if signatures != "" {
		if err := os.WriteFile(filepath.Join(dir, installers.SignaturesName), []byte(signatures), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := installers.Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := installers.Write(dir, m); err != nil {
		t.Fatal(err)
	}
	writeRealSums(t, dir)
	return dir
}

func writeRealSums(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && e.Name() != "SHA256SUMS" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(raw)
		b.WriteString(hex.EncodeToString(h[:]) + "  " + n + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hexSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var packagedFiles = map[string]string{
	"dssone-agent-linux-amd64":        "raw-linux",
	"dssone-agent-windows-amd64.exe":  "raw-windows",
	"DataspaceOneAgent-x64.msi":       "msi-bytes",
	"DataspaceOneAgent-0.1.7.pkg":     "pkg-bytes",
	"dssone-agent_0.1.7-1_amd64.deb":  "deb-bytes",
	"dssone-agent-0.1.7-1.x86_64.rpm": "rpm-bytes",
	"Packages":                        "Package: dssone-agent\n",
	"Release":                         "Origin: DSS ONE\n",
	"repodata/repomd.xml":             "<repomd/>",
	"repodata/aa-primary.xml.gz":      "primary",
}

// The manifest is served with every installer's size, version, SHA-256 and an
// honest signed flag; an unsigned build says unsigned.
func TestInstallersManifestIsServedUnsigned(t *testing.T) {
	h := distServer(t, installerDist(t, packagedFiles, ""))
	rec := get(h, http.MethodGet, "/downloads/agent/installers.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("installers.json: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("cache control %q", cc)
	}
	var m installers.Manifest
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Installers) != 4 {
		t.Fatalf("installers %+v", m.Installers)
	}
	for _, inst := range m.Installers {
		if inst.Signature.Signed {
			t.Errorf("%s claims signed with no verified signature", inst.File)
		}
		if inst.SHA256 != hexSum(packagedFiles[inst.File]) || inst.Size != int64(len(packagedFiles[inst.File])) {
			t.Errorf("%s: size/hash %d %s", inst.File, inst.Size, inst.SHA256)
		}
		if inst.Version != "0.1.7" {
			t.Errorf("%s version %q", inst.File, inst.Version)
		}
	}
	if len(m.Repositories) != 2 || m.Repositories[0].Signature.Signed || m.Repositories[1].Signature.Signed {
		t.Errorf("repositories %+v", m.Repositories)
	}
	if !strings.Contains(rec.Body.String(), `"signed": false`) {
		t.Error("the JSON does not say signed: false")
	}

	// HEAD answers with the length and no body.
	head := get(h, http.MethodHead, "/downloads/agent/installers.json")
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD %d len=%d", head.Code, head.Body.Len())
	}
}

func TestInstallersManifestReportsVerifiedSignatures(t *testing.T) {
	sigs := hexSum("msi-bytes") + "  DataspaceOneAgent-x64.msi  authenticode  signtool verify /pa\n" +
		hexSum("pkg-bytes") + "  DataspaceOneAgent-0.1.7.pkg  developer-id+notarized  pkgutil --check-signature; stapler validate\n"
	h := distServer(t, installerDist(t, packagedFiles, sigs))
	var m installers.Manifest
	if err := json.Unmarshal(get(h, http.MethodGet, "/downloads/agent/installers.json").Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	signed := map[string]installers.Signature{}
	for _, inst := range m.Installers {
		signed[inst.File] = inst.Signature
	}
	if !signed["DataspaceOneAgent-x64.msi"].Signed || signed["DataspaceOneAgent-x64.msi"].Scheme != "authenticode" {
		t.Errorf("msi %+v", signed["DataspaceOneAgent-x64.msi"])
	}
	if !signed["DataspaceOneAgent-0.1.7.pkg"].Notarized {
		t.Errorf("pkg %+v", signed["DataspaceOneAgent-0.1.7.pkg"])
	}
	if signed["dssone-agent_0.1.7-1_amd64.deb"].Signed || signed["dssone-agent-0.1.7-1.x86_64.rpm"].Signed {
		t.Error("deb/rpm have no verified signature and must read unsigned")
	}
}

// Every installer and repository file the manifest lists downloads, the raw
// binaries still do (parity), and nothing unlisted does.
func TestInstallersAndRepositoryFilesAreServed(t *testing.T) {
	dir := installerDist(t, packagedFiles, "")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("no"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := distServer(t, dir)
	for name, body := range packagedFiles {
		rec := get(h, http.MethodGet, "/downloads/agent/"+name)
		if rec.Code != http.StatusOK || rec.Body.String() != body {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
			continue
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", name)
		}
		cd := rec.Header().Get("Content-Disposition")
		if installers.IsRepoName(name) {
			if cd != "" {
				t.Errorf("%s: repository metadata served as an attachment", name)
			}
		} else if cd != `attachment; filename="`+name+`"` {
			t.Errorf("%s: content disposition %q", name, cd)
		}
	}
	for _, path := range []string{
		"/downloads/agent/notes.txt",
		"/downloads/agent/SIGNATURES",
		"/downloads/agent/repodata/",
		"/downloads/agent/dssone-agent_0.1.8-1_amd64.deb",
	} {
		if rec := get(h, http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, rec.Code)
		}
	}
	if rec := get(h, http.MethodGet, "/downloads/agent/repodata/../SHA256SUMS"); rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "repomd") {
		t.Error("a dot-dot path reached a file")
	}
	if rec := get(h, http.MethodPost, "/downloads/agent/installers.json"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST installers.json: %d", rec.Code)
	}
}

// Without a manifest the folder is served as it always was: raw binaries and
// the MSI by its old name. installers.json is an empty manifest (200), so the
// console states "no signed installers published" without a 404.
func TestNoManifestKeepsTodaysDownloads(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"dssone-agent-linux-amd64":  "raw",
		"DataspaceOneAgent-x64.msi": "msi",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeRealSums(t, dir)
	h := distServer(t, dir)
	rec := get(h, http.MethodGet, "/downloads/agent/installers.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("installers.json without a manifest: %d", rec.Code)
	}
	var empty installers.Manifest
	if err := json.Unmarshal(rec.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.Schema != installers.Schema || empty.Installers == nil || len(empty.Installers) != 0 {
		t.Errorf("installers.json without a manifest = %s, want schema %d and an empty list", rec.Body, installers.Schema)
	}
	for _, name := range []string{"dssone-agent-linux-amd64", "DataspaceOneAgent-x64.msi", "SHA256SUMS"} {
		if rec := get(h, http.MethodGet, "/downloads/agent/"+name); rec.Code != http.StatusOK {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
}

// A manifest that no longer describes the files beside it stops the server.
func TestAStaleInstallersManifestFailsAtStart(t *testing.T) {
	next := http.NotFoundHandler()
	t.Run("file changed", func(t *testing.T) {
		dir := installerDist(t, packagedFiles, "")
		if err := os.WriteFile(filepath.Join(dir, "DataspaceOneAgent-x64.msi"), []byte("other"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := WithAgentDist(next, dir, "https://one.example.com"); err == nil {
			t.Fatal("started with a manifest that no longer matches the MSI")
		}
	})
	t.Run("sums disagree", func(t *testing.T) {
		dir := installerDist(t, packagedFiles, "")
		raw, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
		filtered := []string{}
		for _, l := range strings.Split(string(raw), "\n") {
			if !strings.HasSuffix(l, ".deb") {
				filtered = append(filtered, l)
			}
		}
		_ = os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(filtered, "\n")), 0o644)
		if _, err := WithAgentDist(next, dir, "https://one.example.com"); err == nil || !strings.Contains(err.Error(), "SHA256SUMS") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("claims signed", func(t *testing.T) {
		dir := installerDist(t, packagedFiles, "")
		raw, _ := os.ReadFile(filepath.Join(dir, "installers.json"))
		forged := strings.Replace(string(raw), `"signed": false`, `"signed": true`, 1)
		_ = os.WriteFile(filepath.Join(dir, "installers.json"), []byte(forged), 0o644)
		if _, err := WithAgentDist(next, dir, "https://one.example.com"); err == nil {
			t.Fatal("started with an installer marked signed with no scheme or check")
		}
	})
}
