package main

import (
	"encoding/base64"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

// signPack is the offline twin of what reportpack.Generate does with the
// deployment key: Ed25519 over the exact file bytes.
func signPack(t *testing.T, key *pki.SigningKey, pack []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(key.Sign(pack))
}

func TestVerifyReportSignatureRoundTrip(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pack := []byte("%PDF-1.4 one compliance report pack")
	sig := signPack(t, key, pack)

	out, err := checkPackSignature(key.Public, pack, sig, manifest.KeyID(key.Public))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !out.Verified {
		t.Fatalf("expected a verified signature, got %+v", out)
	}
	if out.Unsigned || out.SignatureError != nil {
		t.Fatalf("unexpected outcome %+v", out)
	}
	if !out.KeyIDChecked || out.KeyIDMismatch {
		t.Fatalf("key id check: %+v", out)
	}
	if out.FileSHA256 == "" {
		t.Fatalf("no file sha256 reported")
	}
}

func TestVerifyReportTamperedPackFails(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pack := []byte("%PDF-1.4 original")
	sig := signPack(t, key, pack)

	// One byte changed after signing: the whole point of the check.
	tampered := append(append([]byte{}, pack...), 'x')
	out, err := checkPackSignature(key.Public, tampered, sig, manifest.KeyID(key.Public))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if out.Verified || out.SignatureError == nil {
		t.Fatalf("tampered pack must fail the signature, got %+v", out)
	}

	// A signature from a different key also fails under this key.
	other, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	out, err = checkPackSignature(key.Public, pack, signPack(t, other, pack), "")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if out.Verified || out.SignatureError == nil {
		t.Fatalf("a foreign key's signature must not verify, got %+v", out)
	}
}

func TestVerifyReportKeyIDMismatch(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pack := []byte("pack bytes")
	sig := signPack(t, key, pack)
	other, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	// The signature is valid under key, but the recorded key id names a
	// rotated-out key: the pack must not pass under the new key's id.
	out, err := checkPackSignature(key.Public, pack, sig, manifest.KeyID(other.Public))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !out.KeyIDChecked || !out.KeyIDMismatch {
		t.Fatalf("expected a key id mismatch, got %+v", out)
	}
}

func TestVerifyReportUnsignedPackIsReportedNotFailed(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	out, err := checkPackSignature(key.Public, []byte("an old pack"), "", "")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !out.Unsigned || out.Verified {
		t.Fatalf("no signature must report unsigned, not verified or failed: %+v", out)
	}
}

func TestVerifyReportMalformedSignature(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkPackSignature(key.Public, []byte("pack"), "!!!not base64!!!", ""); err == nil {
		t.Fatal("a non-base64 signature must be an error, not a silent pass")
	}
}
