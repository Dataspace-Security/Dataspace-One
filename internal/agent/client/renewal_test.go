package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// Checking a renewed credential.
//
// Every test here is a version of one question: if the server's answer is wrong,
// does the agent keep the credential that works? It has to, because renewal is
// an mTLS call -- an agent holding a broken certificate cannot ask for a good
// one, and the only recovery is somebody at the machine.
//
// The case that motivated the file is the second one: a certificate for a
// different key. It is not hypothetical. Two renewals in flight, a response
// matched to the wrong request under load, a server bug -- any of them produces
// a certificate that parses, chains, and cannot complete a handshake.

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string) *ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &ca{cert: cert, key: key,
		pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue signs a device certificate for a public key.
func (c *ca) issue(t *testing.T, pub any, notBefore, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "device-1"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAGoodRenewalIsAccepted(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: authority.pem}
	renewed := config.Identity{
		DeviceID:       "device-1",
		CertificatePEM: authority.issue(t, key.Public(), time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
		CAPEM:          authority.pem,
	}

	got, err := verifyRenewal(current, renewed, key)
	if err != nil {
		t.Fatalf("a valid renewal was rejected: %v", err)
	}
	if string(got) != string(authority.pem) {
		t.Fatal("the returned authority is not the one that issued the certificate")
	}
}

// The one the whole file exists for. A certificate for a different key parses,
// chains, and can never complete a handshake -- and before this check the agent
// wrote it over the credential that worked.
func TestACertificateForADifferentKeyIsRejected(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	ours := newKey(t)
	somebodyElses := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: authority.pem}
	renewed := config.Identity{
		CertificatePEM: authority.issue(t, somebodyElses.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
		CAPEM: authority.pem,
	}

	_, err := verifyRenewal(current, renewed, ours)
	if !errors.Is(err, ErrRenewalRejected) {
		t.Fatalf("a certificate for another key was accepted: %v", err)
	}
	if !strings.Contains(err.Error(), "different key") {
		t.Fatalf("the error does not say what is wrong: %v", err)
	}
}

// A certificate from an authority the device does not trust. On its own the
// agent would present it and be refused; the point of catching it here is that
// the refusal happens before the working credential is touched.
func TestACertificateFromAnotherAuthorityIsRejected(t *testing.T) {
	ours := newCA(t, "Alpha Bank Issuing CA")
	theirs := newCA(t, "Somebody Else")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: ours.pem}
	renewed := config.Identity{
		CertificatePEM: theirs.issue(t, key.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
		// The response claims our authority while the certificate came from
		// theirs, which is what a swapped or forged response looks like.
		CAPEM: ours.pem,
	}

	if _, err := verifyRenewal(current, renewed, key); !errors.Is(err, ErrRenewalRejected) {
		t.Fatalf("a certificate from an untrusted authority was accepted: %v", err)
	}
}

// Expiry in either direction is a clock problem somewhere, and installing the
// certificate guarantees the next handshake fails.
//
// Run with and without a pinned authority, and the second is the one that makes
// this a test. x509.Verify checks validity itself, so when a CA is pinned the
// chain check catches an expired certificate whether or not the explicit check
// is there -- mutation testing found exactly that, by deleting the check and
// watching this pass. On the unpinned path there is no chain check, and then the
// explicit one is the only thing standing between an old agent and a credential
// that cannot handshake.
func TestACertificateOutsideItsValidityIsRejected(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	key := newKey(t)

	for _, pinned := range []bool{true, false} {
		current := config.Identity{DeviceID: "device-1"}
		if pinned {
			current.CAPEM = authority.pem
		}
		for name, window := range map[string][2]time.Time{
			"already expired": {time.Now().Add(-48 * time.Hour), time.Now().Add(-time.Hour)},
			"not yet valid":   {time.Now().Add(time.Hour), time.Now().Add(48 * time.Hour)},
		} {
			renewed := config.Identity{
				CertificatePEM: authority.issue(t, key.Public(), window[0], window[1]),
			}
			if pinned {
				renewed.CAPEM = authority.pem
			}
			if _, err := verifyRenewal(current, renewed, key); !errors.Is(err, ErrRenewalRejected) {
				t.Errorf("%s (pinned=%v): accepted (%v)", name, pinned, err)
			}
		}
	}
}

func TestAMalformedCertificateIsRejected(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	key := newKey(t)
	current := config.Identity{DeviceID: "device-1", CAPEM: authority.pem}

	for name, body := range map[string][]byte{
		"empty":       nil,
		"not pem":     []byte("this is not a certificate"),
		"wrong block": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
		"truncated": pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: []byte("not a der certificate")}),
	} {
		renewed := config.Identity{CertificatePEM: body, CAPEM: authority.pem}
		if _, err := verifyRenewal(current, renewed, key); !errors.Is(err, ErrRenewalRejected) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

// A server that does not re-send the chain is not an error. The agent pinned one
// at enrollment and that is still the authority it should be checking against --
// requiring the chain on every renewal would make an older server look hostile.
func TestARenewalWithoutTheChainUsesThePinnedAuthority(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: authority.pem}
	renewed := config.Identity{
		CertificatePEM: authority.issue(t, key.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
		// No CAPEM.
	}

	got, err := verifyRenewal(current, renewed, key)
	if err != nil {
		t.Fatalf("a renewal without the chain was rejected: %v", err)
	}
	if string(got) != string(authority.pem) {
		t.Fatal("the pinned authority was not kept")
	}
}

// And the same certificate is refused when it does not chain to the pinned one,
// which is what makes the previous test a check rather than a shrug.
func TestARenewalWithoutTheChainStillHasToMatchThePin(t *testing.T) {
	ours := newCA(t, "Alpha Bank Issuing CA")
	theirs := newCA(t, "Somebody Else")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: ours.pem}
	renewed := config.Identity{
		CertificatePEM: theirs.issue(t, key.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
	}

	if _, err := verifyRenewal(current, renewed, key); !errors.Is(err, ErrRenewalRejected) {
		t.Fatalf("a certificate from another authority was accepted against the pin: %v", err)
	}
}

// A tenant CA rotates -- it carries an expiry like anything else -- so a renewal
// under a new authority is legitimate. It is also indistinguishable from a
// hostile re-pin by cryptography alone, because there is no root above the
// tenant CA. So it is allowed and reported, and the caller logs it.
func TestACARotationIsAcceptedAndReported(t *testing.T) {
	old := newCA(t, "Alpha Bank Issuing CA 2025")
	fresh := newCA(t, "Alpha Bank Issuing CA 2026")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1", CAPEM: old.pem}
	renewed := config.Identity{
		CertificatePEM: fresh.issue(t, key.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
		CAPEM: fresh.pem,
	}

	got, err := verifyRenewal(current, renewed, key)
	if err != nil {
		t.Fatalf("a rotated authority was rejected: %v", err)
	}
	if string(got) != string(fresh.pem) {
		t.Fatal("the new authority was not adopted")
	}
	if !CARotated(current, renewed) {
		t.Fatal("a changed authority was not reported as a rotation")
	}
	// And an unchanged one is not reported, or the warning becomes noise on
	// every renewal in the fleet.
	if CARotated(current, config.Identity{CAPEM: old.pem}) {
		t.Fatal("an unchanged authority was reported as a rotation")
	}
}

// An agent enrolled before the authority was persisted has nothing to check
// against. Refusing to renew it would strand exactly the fleet least able to
// recover -- the old one -- so the key and validity checks still apply and the
// chain check is skipped.
func TestAnAgentWithNoPinnedAuthorityCanStillRenew(t *testing.T) {
	authority := newCA(t, "Alpha Bank Issuing CA")
	key := newKey(t)

	current := config.Identity{DeviceID: "device-1"} // no CAPEM
	renewed := config.Identity{
		CertificatePEM: authority.issue(t, key.Public(),
			time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)),
	}

	if _, err := verifyRenewal(current, renewed, key); err != nil {
		t.Fatalf("an agent with no pinned authority could not renew: %v", err)
	}

	// The key check still bites, so this is not a way round everything.
	renewed.CertificatePEM = authority.issue(t, newKey(t).Public(),
		time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	if _, err := verifyRenewal(current, renewed, key); !errors.Is(err, ErrRenewalRejected) {
		t.Fatal("an unpinned agent accepted a certificate for another key")
	}
}
