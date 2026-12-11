package agentupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// distWith lays out a release directory holding the given files, listed in
// SHA256SUMS as scripts/finish-agent-dist.sh lists every top-level file.
func distWith(t *testing.T, version string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256([]byte(body))
		sums.WriteString(hex.EncodeToString(s[:]) + "  " + name + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A release carries its installer packages beside the binaries, so the
// descriptor the server signs covers them and a package-installed agent can
// take its own package. Other files in the directory are not offered.
func TestReleaseListsItsPackagesForPackageInstalls(t *testing.T) {
	dir := distWith(t, "0.2.13", map[string]string{
		"dssone-agent-linux-amd64":          "bin linux",
		"dssone-agent-windows-amd64.exe":    "bin windows",
		"dssone-agent_0.2.13-1_amd64.deb":   "deb amd64",
		"dssone-agent_0.2.13-1_arm64.deb":   "deb arm64",
		"dssone-agent-0.2.13-1.x86_64.rpm":  "rpm x86_64",
		"DataspaceOneAgent-x64.msi":         "msi",
		"DataspaceOneAgent-0.2.13.pkg":      "pkg",
		"dssone-agent_0.2.12-1_amd64.deb":   "stale deb",
		"DSSOneSetup-x64.exe":               "setup",
		"dssone-agentw-windows-amd64.exe":   "windowed",
		"dssone-browser-host-linux-amd64":   "host",
		"dssone-agent-0.2.12-1.aarch64.rpm": "stale rpm",
	})
	rel, err := NewCatalog(dir).Release("0.2.13")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"DataspaceOneAgent-0.2.13.pkg", "DataspaceOneAgent-x64.msi", "dssone-agent-0.2.13-1.x86_64.rpm",
		"dssone-agent-linux-amd64", "dssone-agent-windows-amd64.exe", "dssone-agent_0.2.13-1_amd64.deb",
		"dssone-agent_0.2.13-1_arm64.deb"}
	if len(rel.Files) != len(want) {
		t.Errorf("files = %v", rel.Files)
	}
	for _, name := range want {
		if rel.Files[name] == "" {
			t.Errorf("%s missing from the release", name)
		}
	}
	if err := rel.Verify(); err != nil {
		t.Fatal(err)
	}

	f, err := NewCatalog(dir).Open("0.2.13", "dssone-agent_0.2.13-1_amd64.deb")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "deb amd64" {
		t.Errorf("served %q", b)
	}
	for _, name := range []string{"dssone-agent_0.2.12-1_amd64.deb", "DSSOneSetup-x64.exe", "SHA256SUMS", "../VERSION"} {
		if _, err := NewCatalog(dir).Open("0.2.13", name); err == nil {
			t.Errorf("%s was served as part of the release", name)
		}
	}
	if !IsBinary("dssone-agent-linux-amd64") || IsBinary("DataspaceOneAgent-x64.msi") {
		t.Error("IsBinary")
	}

	// What the server signs (Service.sign) is rel.Files; an agent verifies
	// it and picks its own package from it.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	desc, _ := json.Marshal(protocol.AgentUpdateDescriptor{Purpose: protocol.AgentUpdatePurpose,
		TenantID: "t", Version: "0.2.13", Seq: 1, Files: rel.Files})
	o, err := selfupdate.VerifyOffer(protocol.AgentUpdate{Version: "0.2.13", Descriptor: desc,
		Signature: ed25519.Sign(priv, desc)}, pub, "dssone-agent-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	for kind, wantName := range map[string]string{
		agentversion.PackageDeb: "dssone-agent_0.2.13-1_amd64.deb",
		agentversion.PackageRPM: "dssone-agent-0.2.13-1.x86_64.rpm",
		agentversion.PackageMSI: "DataspaceOneAgent-x64.msi",
		agentversion.PackagePkg: "DataspaceOneAgent-0.2.13.pkg",
	} {
		got := agentversion.ChoosePackage(o.Files, kind, "amd64", o.Version)
		if got != wantName || o.Files[got] != rel.Files[wantName] {
			t.Errorf("%s: chose %q", kind, got)
		}
	}
}

// Packages alone, with no binary, are not a release.
func TestPackagesWithoutABinaryAreNotARelease(t *testing.T) {
	dir := distWith(t, "0.2.13", map[string]string{"dssone-agent_0.2.13-1_amd64.deb": "deb"})
	if _, err := NewCatalog(dir).Release("0.2.13"); err == nil {
		t.Error("a directory of packages only was read as a release")
	}
}
