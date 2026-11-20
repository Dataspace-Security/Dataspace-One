package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// identityExpiredFor returns an identity whose certificate lapsed `ago` ago, and
// the key that goes with it.
func identityExpiredFor(t *testing.T, ago time.Duration) (config.Identity, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "device"},
		NotBefore:    time.Now().Add(-ago - 30*24*time.Hour),
		NotAfter:     time.Now().Add(-ago),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return config.Identity{
		DeviceID:       "dev-1",
		MachineID:      "m-1",
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, key
}

func TestAnAgentKnowsWhenItsOwnCertificateHasExpired(t *testing.T) {
	expired, _ := identityExpiredFor(t, 24*time.Hour)
	if !CertificateExpired(expired, time.Now()) {
		t.Error("a certificate that lapsed yesterday is not reported as expired")
	}
	// Judged at the moment given, not at some other.
	if CertificateExpired(expired, time.Now().Add(-48*time.Hour)) {
		t.Error("a certificate is reported as expired before it was")
	}
	// A certificate that cannot be read is a different fault, and recovery would
	// only hide it.
	if CertificateExpired(config.Identity{CertificatePEM: []byte("junk")}, time.Now()) {
		t.Error("an unreadable certificate was treated as expired")
	}
}

// What the agent sends: the expired certificate, a CSR for a new key, and a
// signature by the old key over exactly those two -- and no client certificate,
// because the one it has would fail the handshake.
func TestRecoveryRequestCarriesProofOfTheOldKeyAndNoClientCertificate(t *testing.T) {
	id, oldKey := identityExpiredFor(t, 24*time.Hour)

	var got protocol.RecoverRequest
	var peerCerts int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerCerts = len(r.TLS.PeerCertificates)
		if r.URL.Path != "/api/agent/v1/certificate/recover" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusForbidden) // the answer is not what this test is about
	}))
	t.Cleanup(srv.Close)

	_, err := RecoverCertificate(context.Background(), srv.URL, id, true)
	if !errors.Is(err, ErrRecoveryRefused) {
		t.Fatalf("err = %v, want ErrRecoveryRefused", err)
	}
	if peerCerts != 0 {
		t.Errorf("the request presented %d client certificates, want none", peerCerts)
	}
	block, _ := pem.Decode(id.CertificatePEM)
	if string(got.Certificate) != string(block.Bytes) {
		t.Error("the request did not carry the expired certificate")
	}
	if !ecdsa.VerifyASN1(&oldKey.PublicKey, protocol.RecoveryDigest(got.Certificate, got.CSR), got.Proof) {
		t.Error("the proof is not a signature by the old key over the certificate and the CSR")
	}
	csr, err := x509.ParseCertificateRequest(got.CSR)
	if err != nil {
		t.Fatalf("the CSR does not parse: %v", err)
	}
	if csr.PublicKey.(*ecdsa.PublicKey).Equal(&oldKey.PublicKey) {
		t.Error("the new certificate was requested for the old key; recovery should move to a new one")
	}
}

// 403 is the server saying no to this device, and nothing about trying again
// helps. Anything else -- busy, down, rate limited -- is the server not having
// answered, and the agent has to keep trying later rather than give up.
func TestOnlyAForbiddenAnswerIsAFinalRefusal(t *testing.T) {
	for _, tc := range []struct {
		status  int
		refused bool
	}{
		{http.StatusForbidden, true},
		{http.StatusTooManyRequests, false},
		{http.StatusServiceUnavailable, false},
		{http.StatusInternalServerError, false},
	} {
		id, _ := identityExpiredFor(t, 24*time.Hour)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
		}))
		_, err := RecoverCertificate(context.Background(), srv.URL, id, true)
		srv.Close()
		if err == nil {
			t.Fatalf("status %d: no error", tc.status)
		}
		if got := errors.Is(err, ErrRecoveryRefused); got != tc.refused {
			t.Errorf("status %d: refused = %v, want %v (err %v)", tc.status, got, tc.refused, err)
		}
	}
}
