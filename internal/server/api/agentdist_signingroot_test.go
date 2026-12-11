package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// certPEM makes a certificate; ca says whether it is a CA. It returns the PEM
// and the DER's SHA-256.
func certPEM(t *testing.T, ca bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:])
}

// withRoot adds signing-root.crt to a dist directory and lists it in SHA256SUMS.
func withRoot(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, SigningRootName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "SHA256SUMS"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  " + SigningRootName + "\n"); err != nil {
		t.Fatal(err)
	}
}

func TestTheWindowsScriptTrustsThePublishedSigningRootAndPinsIt(t *testing.T) {
	dir := distDir(t, "dssone-agent-windows-amd64.exe")
	pemText, sha := certPEM(t, true)
	withRoot(t, dir, pemText)
	h := distServer(t, dir)

	script := get(h, http.MethodGet, "/install/windows.ps1").Body.String()
	if !strings.Contains(script, "$signingRootSha256 = '"+sha+"'") {
		t.Errorf("the script does not pin the root's SHA-256 %s", sha)
	}
	if strings.Contains(script, "__SIGNING_ROOT_SHA256__") {
		t.Error("the placeholder was left in the script")
	}
	for _, want := range []string{"Cert:\\LocalMachine\\Root", "Get-Verified 'signing-root.crt'", "-and $admin"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	// It is served, as a download, for the script to fetch.
	rec := get(h, http.MethodGet, "/downloads/agent/signing-root.crt")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("signing-root.crt: %d", rec.Code)
	}
}

func TestWithoutASigningRootTheScriptTrustsNothing(t *testing.T) {
	h := distServer(t, distDir(t, "dssone-agent-windows-amd64.exe"))
	script := get(h, http.MethodGet, "/install/windows.ps1").Body.String()
	if !strings.Contains(script, "$signingRootSha256 = ''") {
		t.Error("no root is published, so the pinned value must be empty")
	}
	if rec := get(h, http.MethodGet, "/downloads/agent/signing-root.crt"); rec.Code != http.StatusNotFound {
		t.Errorf("an unpublished root must 404, got %d", rec.Code)
	}
}

func TestTheServerRefusesASigningRootThatIsNotOneCACertificate(t *testing.T) {
	leaf, _ := certPEM(t, false)
	ca, _ := certPEM(t, true)
	for name, content := range map[string]string{
		"a private key":     "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
		"a leaf, not a CA":  leaf,
		"two certificates":  ca + ca,
		"not a certificate": "hello",
	} {
		dir := distDir(t, "dssone-agent-windows-amd64.exe")
		withRoot(t, dir, content)
		if _, err := WithAgentDist(http.NotFoundHandler(), dir, "https://one.example.com"); err == nil {
			t.Errorf("%s: the server must refuse to start, it would tell machines to trust it", name)
		}
	}
}
