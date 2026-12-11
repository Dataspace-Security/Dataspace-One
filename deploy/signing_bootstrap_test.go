package deploy_test

// scripts/signing-bootstrap.sh makes the build's signing identities and stores
// them as repository secrets and variables, and renews the Windows signing
// certificate before it expires, with nobody doing anything by hand. This runs
// it against a stand-in for the gh command that keeps what it is given in a
// directory, so what would be stored in GitHub is inspected: that every secret
// and variable is there, that no secret is printed, that the stored pieces
// work together, that a second init will not replace the root, and that renew
// keeps the same root.

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeGH = `#!/usr/bin/env bash
# secret set NAME --repo R (value on stdin); variable set NAME --repo R --body V;
# variable get NAME --repo R
state="$FAKE_GH_STATE"
case "$1 $2" in
"secret set") cat >"$state/secret.$3" ;;
"variable set") name="$3"; while [ $# -gt 0 ]; do [ "$1" = "--body" ] && printf '%s' "$2" >"$state/var.$name"; shift; done ;;
"variable get") [ -f "$state/var.$3" ] && cat "$state/var.$3" || exit 1 ;;
*) exit 1 ;;
esac
`

func TestSigningBootstrapStoresAWorkingIdentityAndRenewsIt(t *testing.T) {
	for _, tool := range []string{"openssl", "gpg", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	bin := t.TempDir()
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_GH_STATE="+state, "REPO=acme/product")

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(state, name))
		if err != nil {
			t.Fatalf("%s was not stored: %v", name, err)
		}
		return string(b)
	}

	out, err := runSigningScript(t, env, "scripts/signing-bootstrap.sh", "init")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, f := range []string{"secret.WINDOWS_SIGNING_CERT", "secret.WINDOWS_SIGNING_PASSWORD", "secret.SIGNING_ROOT_KEY",
		"secret.SIGNING_ROOT_KEY_PASSPHRASE", "secret.LINUX_GPG_KEY", "secret.LINUX_GPG_PASSPHRASE",
		"var.SIGNING_ROOT_CERT", "var.SIGNING_SIGNER_EXPIRES", "var.SIGNING_MODE"} {
		if strings.TrimSpace(read(f)) == "" {
			t.Errorf("%s is empty", f)
		}
	}
	if read("var.SIGNING_MODE") != "internal-ca" {
		t.Errorf("SIGNING_MODE = %q", read("var.SIGNING_MODE"))
	}
	for _, f := range []string{"secret.WINDOWS_SIGNING_PASSWORD", "secret.SIGNING_ROOT_KEY_PASSPHRASE", "secret.LINUX_GPG_PASSPHRASE"} {
		if strings.Contains(string(out), read(f)) {
			t.Errorf("init printed the secret %s", f)
		}
	}
	if !strings.Contains(read("secret.LINUX_GPG_KEY"), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Error("LINUX_GPG_KEY is not a private key block")
	}

	// The stored pieces fit: the .pfx opens with the stored password, and its
	// signer chains to the stored root, which is public and limited to code signing.
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pfxBytes, err := base64.StdEncoding.DecodeString(read("secret.WINDOWS_SIGNING_CERT"))
	if err != nil {
		t.Fatalf("WINDOWS_SIGNING_CERT is not base64: %v", err)
	}
	pfx := write("s.pfx", pfxBytes)
	rootPEM, err := base64.StdEncoding.DecodeString(read("var.SIGNING_ROOT_CERT"))
	if err != nil || bytes.Contains(rootPEM, []byte("PRIVATE KEY")) {
		t.Fatalf("SIGNING_ROOT_CERT must be a public certificate: %v", err)
	}
	root := write("root.crt", rootPEM)
	signerPEM, err := exec.Command("openssl", "pkcs12", "-in", pfx, "-passin", "pass:"+read("secret.WINDOWS_SIGNING_PASSWORD"),
		"-clcerts", "-nokeys").Output()
	if err != nil {
		t.Fatalf("the stored password does not open the stored .pfx: %v", err)
	}
	signer := write("signer.crt", signerPEM)
	if o, err := exec.Command("openssl", "verify", "-CAfile", root, signer).CombinedOutput(); err != nil {
		t.Fatalf("the signer does not chain to the stored root: %v\n%s", err, o)
	}

	// A second init must not replace the root machines trust.
	if o, err := runSigningScript(t, env, "scripts/signing-bootstrap.sh", "init"); err == nil {
		t.Fatalf("a second init must refuse:\n%s", o)
	}

	// Renew when the certificate is far from expiry: nothing happens.
	renewEnv := append(env, "SIGNING_ROOT_KEY="+read("secret.SIGNING_ROOT_KEY"),
		"SIGNING_ROOT_KEY_PASSPHRASE="+read("secret.SIGNING_ROOT_KEY_PASSPHRASE"))
	before := read("secret.WINDOWS_SIGNING_CERT")
	if o, err := runSigningScript(t, renewEnv, "scripts/signing-bootstrap.sh", "renew"); err != nil || !strings.Contains(string(o), "nothing to do") {
		t.Fatalf("renew far from expiry: %v\n%s", err, o)
	}
	if read("secret.WINDOWS_SIGNING_CERT") != before {
		t.Error("renew changed the certificate that was not near expiry")
	}

	// Near expiry it renews, under the same root.
	soon := time.Now().UTC().AddDate(0, 0, 10).Format("2006-01-02")
	if err := os.WriteFile(filepath.Join(state, "var.SIGNING_SIGNER_EXPIRES"), []byte(soon), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, err := runSigningScript(t, renewEnv, "scripts/signing-bootstrap.sh", "renew"); err != nil {
		t.Fatalf("renew near expiry: %v\n%s", err, o)
	}
	if read("secret.WINDOWS_SIGNING_CERT") == before {
		t.Fatal("renew near expiry did not issue a new certificate")
	}
	if read("var.SIGNING_ROOT_CERT") != base64.StdEncoding.EncodeToString(rootPEM) {
		t.Error("renew changed the root, which would orphan every machine that trusts it")
	}
	newPfx, _ := base64.StdEncoding.DecodeString(read("secret.WINDOWS_SIGNING_CERT"))
	newSigner, err := exec.Command("openssl", "pkcs12", "-in", write("n.pfx", newPfx), "-passin", "pass:"+read("secret.WINDOWS_SIGNING_PASSWORD"),
		"-clcerts", "-nokeys").Output()
	if err != nil {
		t.Fatalf("the new password does not open the new .pfx: %v", err)
	}
	if o, err := exec.Command("openssl", "verify", "-CAfile", root, write("n.crt", newSigner)).CombinedOutput(); err != nil {
		t.Fatalf("the renewed signer does not chain to the same root: %v\n%s", err, o)
	}
}
