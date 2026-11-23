package crx

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Where Chrome is installed, Chrome itself packs an extension with a
// throwaway key and this package parses and verifies the result: the two
// agree on the CRX3 layout, the signature and the ID. Skipped where there is
// no Chrome, which is CI.
func TestChromesOwnPackageParses(t *testing.T) {
	chrome, err := exec.LookPath("google-chrome")
	if err != nil {
		t.Skip("no google-chrome")
	}
	key := throwawayKey(t)
	dir := t.TempDir()
	ext := filepath.Join(dir, "ext")
	if err := os.MkdirAll(ext, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ext, "manifest.json"),
		[]byte(`{"manifest_version":3,"name":"x","version":"2.3.4"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(chrome, "--headless=new", "--no-first-run", "--disable-gpu",
		"--user-data-dir="+filepath.Join(dir, "profile"),
		"--pack-extension="+ext, "--pack-extension-key="+keyPath)
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Skipf("start chrome: %v", err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Skip("chrome did not finish packing")
	}
	b, err := os.ReadFile(ext + ".crx")
	if err != nil {
		t.Fatalf("chrome wrote no package: %v", err)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatalf("Chrome's own CRX does not parse: %v", err)
	}
	pub, _ := PublicKeyDER(key)
	if p.ID != ID(pub) || p.Manifest.Version != "2.3.4" {
		t.Errorf("Chrome's package: ID %s version %s, want %s", p.ID, p.Manifest.Version, ID(pub))
	}
}
