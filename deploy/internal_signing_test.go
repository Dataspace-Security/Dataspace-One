package deploy_test

// Signing the Windows agent with your own CA (docs/deploy/internal-signing.md):
// scripts/internal-ca.sh makes the CA and the signing certificate, and
// scripts/sign-windows.sh in internal-ca mode signs with it and verifies against
// the root. This runs both on a real Windows executable, so a change that breaks
// the chain, the code-signing key usage or the verification fails here and not
// on release day. It needs openssl and osslsigncode, and skips without them.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInternalCASignsAndVerifiesAWindowsExecutable(t *testing.T) {
	for _, tool := range []string{"openssl", "osslsigncode", "bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()

	// A real Windows PE to sign.
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module hello\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dist := filepath.Join(dir, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dist, "agent.exe")
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Dir = src
	build.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build a Windows exe: %v\n%s", err, out)
	}

	env := append(os.Environ(), "ROOT_CA_PASSPHRASE=root-pass", "SIGNING_PFX_PASSWORD=pfx-pass")
	ca := filepath.Join(dir, "ca")
	if out, err := runSigningScript(t, env, "scripts/internal-ca.sh", "init", ca); err != nil {
		t.Fatalf("internal-ca init: %v\n%s", err, out)
	}
	if out, err := runSigningScript(t, env, "scripts/internal-ca.sh", "init", ca); err == nil {
		t.Fatalf("a second init must refuse to replace the root:\n%s", out)
	}
	for _, f := range []string{"root.key", "root.crt", "signing.key", "signing.crt", "signing.pfx"} {
		if _, err := os.Stat(filepath.Join(ca, f)); err != nil {
			t.Fatalf("%s missing: %v", f, err)
		}
	}

	pfx, err := os.ReadFile(filepath.Join(ca, "signing.pfx"))
	if err != nil {
		t.Fatal(err)
	}
	b64, err := exec.Command("base64", "-w0", filepath.Join(ca, "signing.pfx")).Output()
	if err != nil || len(pfx) == 0 {
		t.Fatalf("base64 the pfx: %v", err)
	}
	sign := append(env, "SIGNING_MODE=internal-ca", "WINDOWS_SIGNING_CERT="+string(b64),
		"WINDOWS_SIGNING_PASSWORD=pfx-pass", "WINDOWS_TIMESTAMP_URL=none")
	if out, err := runSigningScript(t, sign, "scripts/sign-windows.sh", exe); err != nil {
		t.Fatalf("sign-windows internal-ca: %v\n%s", err, out)
	}
	rec, err := os.ReadFile(filepath.Join(dist, "SIGNATURES"))
	if err != nil || !strings.Contains(string(rec), "agent.exe  authenticode") {
		t.Fatalf("a verified signature is recorded: %q (%v)", rec, err)
	}

	// The signature verifies against the root, and not against nothing: plain
	// verification (the system store) must reject an internal root.
	if out, err := exec.Command("osslsigncode", "verify", "-CAfile", filepath.Join(ca, "root.crt"), "-in", exe).CombinedOutput(); err != nil {
		t.Fatalf("verify against the root: %v\n%s", err, out)
	}
	if out, err := exec.Command("osslsigncode", "verify", "-in", exe).CombinedOutput(); err == nil {
		t.Fatalf("an internal root must not verify against the system store:\n%s", out)
	}

	// Another CA's root does not vouch for it.
	other := filepath.Join(dir, "other")
	if out, err := runSigningScript(t, env, "scripts/internal-ca.sh", "init", other); err != nil {
		t.Fatalf("second CA: %v\n%s", err, out)
	}
	if out, err := exec.Command("osslsigncode", "verify", "-CAfile", filepath.Join(other, "root.crt"), "-in", exe).CombinedOutput(); err == nil {
		t.Fatalf("another CA's root must not verify the signature:\n%s", out)
	}

	// The signing certificate is for code signing only, and is not a CA.
	text, err := exec.Command("openssl", "x509", "-in", filepath.Join(ca, "signing.crt"), "-noout", "-text").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Code Signing", "CA:FALSE", "Digital Signature"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("signing.crt lacks %q", want)
		}
	}

	// The root is limited to code signing, so trusting it does not trust it
	// for websites.
	rootText, err := exec.Command("openssl", "x509", "-in", filepath.Join(ca, "root.crt"), "-noout", "-text").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CA:TRUE", "Code Signing"} {
		if !strings.Contains(string(rootText), want) {
			t.Errorf("root.crt lacks %q", want)
		}
	}

	// renew keeps the root and issues a new signing certificate under it.
	before, _ := os.ReadFile(filepath.Join(ca, "signing.crt"))
	if out, err := runSigningScript(t, env, "scripts/internal-ca.sh", "renew", ca); err != nil {
		t.Fatalf("renew: %v\n%s", err, out)
	}
	after, _ := os.ReadFile(filepath.Join(ca, "signing.crt"))
	if string(before) == string(after) {
		t.Error("renew did not issue a new signing certificate")
	}
	if out, err := exec.Command("openssl", "verify", "-CAfile",
		filepath.Join(ca, "root.crt"), filepath.Join(ca, "signing.crt")).CombinedOutput(); err != nil {
		t.Fatalf("the renewed certificate does not chain to the root: %v\n%s", err, out)
	}
}

// runScript runs a repository script from the repository root.
func runSigningScript(t *testing.T, env []string, script string, args ...string) ([]byte, error) {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{filepath.Join(root, script)}, args...)...)
	cmd.Dir = root
	cmd.Env = env
	return cmd.CombinedOutput()
}
