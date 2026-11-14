package pki_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
)

func newCSR(t *testing.T, subject string, key any) []byte {
	t.Helper()
	if key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		key = k
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	return der
}

func newCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.NewCA("tenant-ca", time.Now())
	if err != nil {
		t.Fatalf("new ca: %v", err)
	}
	return ca
}

// --- Sealing --------------------------------------------------------------

func TestSealRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatalf("new sealer: %v", err)
	}

	secret := []byte("a private key")
	sealed, err := sealer.Seal(context.Background(), secret)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(string(sealed), string(secret)) {
		t.Fatal("sealed value contains the plaintext")
	}

	opened, err := sealer.Open(context.Background(), sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(opened) != string(secret) {
		t.Errorf("opened %q, want %q", opened, secret)
	}
}

func TestSealIsNonDeterministic(t *testing.T) {
	key := make([]byte, 32)
	sealer, _ := pki.NewAESSealer(key)

	a, _ := sealer.Seal(context.Background(), []byte("same input"))
	b, _ := sealer.Seal(context.Background(), []byte("same input"))
	if string(a) == string(b) {
		t.Error("sealing the same plaintext twice produced identical ciphertext; the nonce is not random")
	}
}

func TestOpenRejectsTamperedCiphertext(t *testing.T) {
	key := make([]byte, 32)
	sealer, _ := pki.NewAESSealer(key)

	sealed, _ := sealer.Seal(context.Background(), []byte("a private key"))
	sealed[len(sealed)-1] ^= 0xff

	if _, err := sealer.Open(context.Background(), sealed); err == nil {
		t.Error("opened a tampered ciphertext")
	}
}

func TestSealerRejectsWrongKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := pki.NewAESSealer(make([]byte, n)); err == nil {
			t.Errorf("accepted a %d-byte key encryption key", n)
		}
	}
}

// --- CA -------------------------------------------------------------------

func TestCASealRoundTrip(t *testing.T) {
	ca := newCA(t)
	sealer, _ := pki.NewAESSealer(make([]byte, 32))

	certDER, sealedKey, err := ca.Seal(context.Background(), sealer)
	if err != nil {
		t.Fatalf("seal ca: %v", err)
	}

	loaded, err := pki.LoadCA(context.Background(), certDER, sealedKey, sealer)
	if err != nil {
		t.Fatalf("load ca: %v", err)
	}

	// The reloaded CA must be able to issue certificates the original CA's
	// certificate verifies -- proving the private key survived the round trip.
	issued, err := loaded.IssueDeviceCert(mustParseCSR(t, newCSR(t, "ignored", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, time.Now())
	if err != nil {
		t.Fatalf("issue from reloaded ca: %v", err)
	}
	if err := issued.Certificate.CheckSignatureFrom(ca.Cert); err != nil {
		t.Errorf("certificate from reloaded ca does not verify against the original: %v", err)
	}
}

func TestCACannotIssueIntermediates(t *testing.T) {
	ca := newCA(t)

	if !ca.Cert.MaxPathLenZero {
		t.Error("CA does not set MaxPathLen=0; a device certificate could chain further")
	}
	if ca.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA cannot sign certificates")
	}
}

// --- CSR handling ---------------------------------------------------------

func mustParseCSR(t *testing.T, der []byte) *x509.CertificateRequest {
	t.Helper()
	csr, err := pki.ParseCSR(der)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	return csr
}

func TestParseCSRRejectsGarbage(t *testing.T) {
	for name, der := range map[string][]byte{
		"empty":  {},
		"random": []byte("this is not a certificate request"),
		"huge":   make([]byte, 32*1024),
	} {
		if _, err := pki.ParseCSR(der); !errors.Is(err, pki.ErrBadCSR) {
			t.Errorf("%s: err = %v, want ErrBadCSR", name, err)
		}
	}
}

// TestParseCSRRejectsForgedSignature: the CSR signature is what proves the
// requester holds the private key. Without this check, anyone could enrol a
// certificate for a public key they do not control.
func TestParseCSRRejectsForgedSignature(t *testing.T) {
	der := newCSR(t, "device", nil)

	// Flip a byte in the signature at the end of the structure.
	tampered := make([]byte, len(der))
	copy(tampered, der)
	tampered[len(tampered)-1] ^= 0xff

	if _, err := pki.ParseCSR(tampered); err == nil {
		t.Error("accepted a certificate request whose signature does not verify")
	}
}

func TestParseCSRRejectsWeakRSAKeys(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	_, err = pki.ParseCSR(newCSR(t, "device", weak))
	if !errors.Is(err, pki.ErrWeakKey) {
		t.Errorf("err = %v, want ErrWeakKey for a 2048-bit RSA key", err)
	}
}

func TestParseCSRAcceptsStrongKeys(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.ParseCSR(newCSR(t, "device", p384)); err != nil {
		t.Errorf("rejected a P-384 key: %v", err)
	}
}

// --- Issuance -------------------------------------------------------------

// TestIssuedCertIgnoresRequestedSubject: the requester does not get to choose
// what its certificate says. If the subject came from the CSR, a device could
// name itself after another device.
func TestIssuedCertIgnoresRequestedSubject(t *testing.T) {
	ca := newCA(t)
	id := pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}

	csr := mustParseCSR(t, newCSR(t, "i-am-the-admin-device", nil))
	issued, err := ca.IssueDeviceCert(csr, id, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	if got := issued.Certificate.Subject.CommonName; got != id.DeviceID.String() {
		t.Errorf("common name = %q, want the assigned device id %q", got, id.DeviceID)
	}
}

func TestIssuedCertIsClientAuthOnly(t *testing.T) {
	ca := newCA(t)
	issued, err := ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	if len(issued.Certificate.ExtKeyUsage) != 1 ||
		issued.Certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ext key usage = %v, want ClientAuth only — a device certificate must not be able to impersonate the control plane",
			issued.Certificate.ExtKeyUsage)
	}
	if issued.Certificate.IsCA {
		t.Error("issued a CA certificate to a device")
	}
}

func TestIssuedCertChainsToItsCA(t *testing.T) {
	ca := newCA(t)
	issued, err := ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := issued.Certificate.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("issued certificate does not verify against its own CA: %v", err)
	}
}

// TestCertificateFromAnotherTenantsCADoesNotVerify is the property ADR-0006
// buys: tenant separation is enforced by which key signed the chain, so a
// certificate cannot be moved between tenants.
func TestCertificateFromAnotherTenantsCADoesNotVerify(t *testing.T) {
	caA, caB := newCA(t), newCA(t)

	issued, err := caA.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	poolB := x509.NewCertPool()
	poolB.AddCert(caB.Cert)
	if _, err := issued.Certificate.Verify(x509.VerifyOptions{
		Roots:     poolB,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Error("a certificate issued by tenant A's CA verified against tenant B's CA")
	}
}

func TestIssuedCertNeverOutlivesItsCA(t *testing.T) {
	// A CA close to expiry must not sign a device certificate that outlasts it.
	now := time.Now()
	ca, err := pki.NewCA("expiring-ca", now.Add(-pki.CAValidity+7*24*time.Hour))
	if err != nil {
		t.Fatalf("new ca: %v", err)
	}

	issued, err := ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if issued.NotAfter.After(ca.Cert.NotAfter) {
		t.Errorf("device certificate expires %v, after its CA at %v", issued.NotAfter, ca.Cert.NotAfter)
	}
}

func TestExpiredCACannotIssue(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("old-ca", now.Add(-pki.CAValidity-24*time.Hour))
	if err != nil {
		t.Fatalf("new ca: %v", err)
	}

	_, err = ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, now)
	if !errors.Is(err, pki.ErrCAExpired) {
		t.Errorf("err = %v, want ErrCAExpired", err)
	}
}

func TestSerialsAreUnpredictable(t *testing.T) {
	ca := newCA(t)
	seen := map[string]bool{}

	for i := 0; i < 50; i++ {
		issued, err := ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
			pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, time.Now())
		if err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
		if seen[issued.Serial] {
			t.Fatalf("duplicate serial %s", issued.Serial)
		}
		seen[issued.Serial] = true

		if issued.Certificate.SerialNumber.Sign() <= 0 {
			t.Fatal("serial number is not positive")
		}
	}
}

func TestShouldRenewAtHalfLife(t *testing.T) {
	ca := newCA(t)
	now := time.Now()
	issued, err := ca.IssueDeviceCert(mustParseCSR(t, newCSR(t, "d", nil)),
		pki.DeviceIdentity{TenantID: uuid.New(), DeviceID: uuid.New()}, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	if pki.ShouldRenew(issued.Certificate, now) {
		t.Error("a freshly issued certificate wants renewing")
	}
	if !pki.ShouldRenew(issued.Certificate, now.Add(pki.DeviceCertValidity*3/4)) {
		t.Error("a certificate three quarters through its life does not want renewing")
	}
}

// --- Enrollment tokens ----------------------------------------------------

func TestEnrollmentTokensAreUniqueAndPrefixed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		token, hash, err := pki.NewEnrollmentToken()
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if !strings.HasPrefix(token, pki.TokenPrefix) {
			t.Fatalf("token %q lacks the scanner-detectable prefix", token)
		}
		if seen[token] {
			t.Fatal("generated a duplicate enrollment token")
		}
		seen[token] = true

		if string(hash) == token {
			t.Fatal("the stored hash is the token itself")
		}
		if got := pki.HashEnrollmentToken(token); string(got) != string(hash) {
			t.Fatal("hashing a token did not reproduce its stored hash")
		}
	}
}

func TestHashEnrollmentTokenIgnoresSurroundingWhitespace(t *testing.T) {
	// Tokens get pasted into installer commands and pick up newlines on the way.
	token, hash, err := pki.NewEnrollmentToken()
	if err != nil {
		t.Fatal(err)
	}
	if got := pki.HashEnrollmentToken("  " + token + "\n"); string(got) != string(hash) {
		t.Error("a token with surrounding whitespace hashed differently")
	}
}

func TestRedactTokenKeepsOnlyATail(t *testing.T) {
	token, _, err := pki.NewEnrollmentToken()
	if err != nil {
		t.Fatal(err)
	}
	redacted := pki.RedactToken(token, pki.TokenPrefix)

	if strings.Contains(redacted, strings.TrimPrefix(token, pki.TokenPrefix)) {
		t.Errorf("redacted form %q still contains the token", redacted)
	}
	if len(redacted) > len(pki.TokenPrefix)+8 {
		t.Errorf("redacted form %q reveals too much", redacted)
	}
}

// Service-account tokens share NewToken/HashToken/RedactToken with enrollment
// tokens, but must never be confused with one: same entropy and hashing, a
// different prefix so a scanner or an operator reading a log line can tell
// which kind of credential it is looking at.
func TestServiceAccountTokensAreUniqueAndPrefixed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		token, hash, err := pki.NewServiceAccountToken()
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if !strings.HasPrefix(token, pki.ServiceAccountTokenPrefix) {
			t.Fatalf("token %q lacks the scanner-detectable prefix", token)
		}
		if strings.HasPrefix(token, pki.TokenPrefix) {
			t.Fatalf("token %q collides with the enrollment token prefix", token)
		}
		if seen[token] {
			t.Fatal("generated a duplicate service-account token")
		}
		seen[token] = true

		if got := pki.HashToken(token); string(got) != string(hash) {
			t.Fatal("hashing a token did not reproduce its stored hash")
		}
	}
}

func TestRedactServiceAccountTokenKeepsOnlyATail(t *testing.T) {
	token, _, err := pki.NewServiceAccountToken()
	if err != nil {
		t.Fatal(err)
	}
	redacted := pki.RedactToken(token, pki.ServiceAccountTokenPrefix)

	if strings.Contains(redacted, strings.TrimPrefix(token, pki.ServiceAccountTokenPrefix)) {
		t.Errorf("redacted form %q still contains the token", redacted)
	}
	if !strings.HasPrefix(redacted, pki.ServiceAccountTokenPrefix) {
		t.Errorf("redacted form %q lost its prefix", redacted)
	}
}
