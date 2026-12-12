package deploy_test

// The Linux packages and the apt/yum repository are signed with a GPG key you
// make yourself (scripts/internal-gpg.sh; docs/deploy/internal-signing.md). The
// build imports the private key from LINUX_GPG_KEY and publishes the public
// half, so what matters is that the exported pair works as a pair: the private
// key signs, the public key alone verifies, a different key does not, and the
// passphrase is enforced. Needs gpg; skips without it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gpgIn(t *testing.T, home string, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback"}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func newGPGHome(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "gnupg")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestInternalGPGKeySignsAndTheExportedPublicKeyVerifies(t *testing.T) {
	for _, tool := range []string{"gpg", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := filepath.Join(t.TempDir(), "keys")
	env := append(os.Environ(), "LINUX_GPG_PASSPHRASE=correct horse", "KEY_EMAIL=pkg@example.test")
	if out, err := runSigningScript(t, env, "scripts/internal-gpg.sh", dir); err != nil {
		t.Fatalf("internal-gpg: %v\n%s", err, out)
	}
	if out, err := runSigningScript(t, env, "scripts/internal-gpg.sh", dir); err == nil {
		t.Fatalf("a second run must not replace the existing key:\n%s", out)
	}
	priv := filepath.Join(dir, "linux-signing.key.asc")
	pub := filepath.Join(dir, "linux-signing.pub.asc")
	if st, err := os.Stat(priv); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the private key must exist and be 0600: %v %v", st, err)
	}

	// Signing machine: the private key, as the workflow imports it.
	signer := newGPGHome(t)
	if out, err := gpgIn(t, signer, "correct horse\n", "--passphrase-fd", "0", "--import", priv); err != nil {
		t.Fatalf("import private key: %v\n%s", err, out)
	}
	sig := filepath.Join(t.TempDir(), "Release.gpg")
	payload := filepath.Join(t.TempDir(), "Release")
	if err := os.WriteFile(payload, []byte("Origin: dssone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := gpgIn(t, signer, "correct horse\n", "--passphrase-fd", "0", "--detach-sign", "--armor", "-o", sig, payload); err != nil {
		t.Fatalf("sign with the passphrase: %v\n%s", err, out)
	}
	// A fresh home, so gpg-agent has no cached passphrase to sign with.
	locked := newGPGHome(t)
	if out, err := gpgIn(t, locked, "", "--import", priv); err != nil {
		t.Fatalf("import private key: %v\n%s", err, out)
	}
	if _, err := gpgIn(t, locked, "wrong\n", "--passphrase-fd", "0", "--detach-sign", "--armor", "-o", sig+".2", payload); err == nil {
		t.Fatal("signing with the wrong passphrase must fail")
	}

	// Client: only the public key.
	client := newGPGHome(t)
	if out, err := gpgIn(t, client, "", "--import", pub); err != nil {
		t.Fatalf("import public key: %v\n%s", err, out)
	}
	if out, err := gpgIn(t, client, "", "--verify", sig, payload); err != nil {
		t.Fatalf("the public key must verify the signature: %v\n%s", err, out)
	}

	// A tampered payload, or a different key, must not verify.
	if err := os.WriteFile(payload, []byte("Origin: evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gpgIn(t, client, "", "--verify", sig, payload); err == nil {
		t.Fatal("a tampered file must not verify")
	}
	otherDir := filepath.Join(t.TempDir(), "other")
	if out, err := runSigningScript(t, os.Environ(), "scripts/internal-gpg.sh", otherDir); err != nil {
		t.Fatalf("second key: %v\n%s", err, out)
	}
	stranger := newGPGHome(t)
	if out, err := gpgIn(t, stranger, "", "--import", filepath.Join(otherDir, "linux-signing.pub.asc")); err != nil {
		t.Fatalf("import other public key: %v\n%s", err, out)
	}
	if err := os.WriteFile(payload, []byte("Origin: dssone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gpgIn(t, stranger, "", "--verify", sig, payload); err == nil {
		t.Fatal("another key must not verify the signature")
	}
}
