package agentapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/clocktest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A device that was offline for longer than its certificate lasts must be able
// to come back without a person. Renewal cannot do it: renewal is an mTLS call
// and an expired certificate fails the handshake before the request is read.
// Recovery is the way back, so these tests are about two things at once -- that
// it works for the laptop that was on leave, and that it refuses everything else.

// enrolledAgo enrols a device as if it had done so `ago` earlier and returns it
// with the clock back at the present.
func enrolledAgo(t *testing.T, ago time.Duration) (*fixture, tls.Certificate, protocol.EnrollResponse) {
	t.Helper()
	clock := &clocktest.Offset{}
	f := newFixtureWithClock(t, clock.Now)
	clock.Set(-ago)
	cert, enrolled := f.enroll(t, f.newToken(t, 2), "LAPTOP-1")
	clock.Set(0)
	return f, cert, enrolled
}

// signedRecovery builds a recovery request for cert, with the new key's CSR
// signed by signer (normally the expired certificate's own key).
func signedRecovery(t *testing.T, cert tls.Certificate, signer *ecdsa.PrivateKey) (protocol.RecoverRequest, *ecdsa.PrivateKey) {
	t.Helper()
	newKey, csr := newCSR(t)
	proof, err := ecdsa.SignASN1(rand.Reader, signer, protocol.RecoveryDigest(cert.Certificate[0], csr))
	if err != nil {
		t.Fatal(err)
	}
	return protocol.RecoverRequest{Certificate: cert.Certificate[0], CSR: csr, Proof: proof}, newKey
}

func (f *fixture) recover(t *testing.T, req protocol.RecoverRequest) (*http.Response, []byte) {
	t.Helper()
	// No client certificate: the caller's is expired, which is the point.
	return f.post(t, f.client(), "/api/agent/v1/certificate/recover", req)
}

func TestAnExpiredCertificateIsRecoveredWithNoTokenAndNoPerson(t *testing.T) {
	// Enrolled 40 days ago; the certificate lasts 30, so it lapsed 10 days ago.
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)

	// The starting point is real: the expired certificate cannot even connect,
	// so renewal, which needs it, cannot help.
	if resp, err := f.client(cert).Post(f.httpsrv.URL+"/api/agent/v1/heartbeat", "application/json", nil); err == nil {
		resp.Body.Close()
		t.Fatalf("the expired certificate completed a request (status %d); the test is not testing expiry", resp.StatusCode)
	}

	req, newKey := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	resp, body := f.recover(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recover = %d, body %s", resp.StatusCode, body)
	}
	var out protocol.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(out.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.After(time.Now().Add(29 * 24 * time.Hour)) {
		t.Errorf("the recovered certificate expires %s, want a fresh 30 days", leaf.NotAfter)
	}

	// It works, for the same device.
	recovered := tls.Certificate{Certificate: [][]byte{out.Certificate}, PrivateKey: newKey, Leaf: leaf}
	if resp, body := f.post(t, f.client(recovered), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); resp.StatusCode != http.StatusOK {
		t.Errorf("heartbeat with the recovered certificate = %d, body %s", resp.StatusCode, body)
	}
}

// There is no limit. A device is not removed by being switched off: a laptop on
// a year's leave, or one found in a cupboard, comes back and recovers. What ends
// a device is an administrator revoking it, below.
func TestRecoveryHasNoTimeLimit(t *testing.T) {
	for _, ago := range []time.Duration{
		40 * 24 * time.Hour,
		400 * 24 * time.Hour,
		3 * 365 * 24 * time.Hour,
	} {
		f, cert, _ := enrolledAgo(t, ago)

		req, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
		if resp, body := f.recover(t, req); resp.StatusCode != http.StatusOK {
			t.Errorf("recover after %s dark = %d, want 200 (body %s)", ago, resp.StatusCode, body)
		}
	}
}

// Revocation is how an administrator says a device must not come back: a lost
// laptop, a person who left. Time does not undo it.
func TestARevokedDeviceCannotRecoverAnExpiredCertificate(t *testing.T) {
	f, cert, enrolled := enrolledAgo(t, 40*24*time.Hour)
	deviceID, err := uuid.Parse(enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.RevokeDeviceCertificates(context.Background(), f.tenant.ID, deviceID, "device lost"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	req, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("recover after revocation = %d, want 403 (body %s)", resp.StatusCode, body)
	}
}

// The certificate is public to anyone who has seen it. What makes the request
// the device's is the signature, so a request signed with any other key is not.
func TestRecoveryNeedsProofOfTheCertificatesPrivateKey(t *testing.T) {
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)

	someoneElse, _ := newCSR(t)
	req, _ := signedRecovery(t, cert, someoneElse)
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("recover signed by the wrong key = %d, want 403 (body %s)", resp.StatusCode, body)
	}

	// And a proof is for the request it signed: moving a valid one onto a CSR for
	// a different key does not get that key a certificate.
	good, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	_, otherCSR := newCSR(t)
	good.CSR = otherCSR
	if resp, body := f.recover(t, good); resp.StatusCode != http.StatusForbidden {
		t.Errorf("recover with the proof moved to another CSR = %d, want 403 (body %s)", resp.StatusCode, body)
	}
}

// The answer to a recovery can be lost on its way back. The device then still
// holds only its old certificate and must be able to ask again; if the first
// answer had retired that certificate, it would be refused for ever and the
// laptop would sit disconnected until someone visited it.
func TestARecoveryWhoseAnswerWasLostCanBeAskedForAgain(t *testing.T) {
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)

	req, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusOK {
		t.Fatalf("first recover = %d, body %s", resp.StatusCode, body)
	}
	// The same request again, as a device that never saw the answer would send.
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusOK {
		t.Errorf("asking again after a lost answer = %d, want 200 (body %s)", resp.StatusCode, body)
	}
	// And so can a request with a new key, which is what the agent sends.
	again, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	if resp, body := f.recover(t, again); resp.StatusCode != http.StatusOK {
		t.Errorf("a fresh request after a lost answer = %d, want 200 (body %s)", resp.StatusCode, body)
	}
}

// Once the device has used a recovered certificate to renew -- which supersedes
// everything it holds -- the old certificate is no longer the device's, and
// neither it nor a recorded request can recover anything again.
func TestAfterRenewingARecoveryRequestCannotBeReplayed(t *testing.T) {
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)

	req, newKey := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	resp, body := f.recover(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recover = %d, body %s", resp.StatusCode, body)
	}
	var out protocol.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(out.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	recovered := tls.Certificate{Certificate: [][]byte{out.Certificate}, PrivateKey: newKey, Leaf: leaf}

	_, csr := newCSR(t)
	if resp, body := f.post(t, f.client(recovered), "/api/agent/v1/certificate/renew", map[string]any{"csr": csr}); resp.StatusCode != http.StatusOK {
		t.Fatalf("renew with the recovered certificate = %d, body %s", resp.StatusCode, body)
	}

	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("replayed recover after the device renewed = %d, want 403 (body %s)", resp.StatusCode, body)
	}
}

// An administrator revoking the device between recovery's check and its write
// must win: nothing may be issued behind a revocation. The store makes the
// check and the write one transaction; this drives its refusal directly.
func TestARecoveryCannotIssueBehindARevocation(t *testing.T) {
	f, cert, enrolled := enrolledAgo(t, 40*24*time.Hour)
	deviceID, err := uuid.Parse(enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(leaf.Raw)

	if _, err := f.env.DB.RevokeDeviceCertificates(context.Background(), f.tenant.ID, deviceID, "device lost"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_, err = f.env.DB.InsertRecoveredCertificate(context.Background(), store.DeviceCertificate{
		TenantID: f.tenant.ID, DeviceID: deviceID, SerialNumber: "ff", Fingerprint: []byte("new"),
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}, fingerprint[:])
	if !errors.Is(err, store.ErrRecoveryBasisRevoked) {
		t.Errorf("recorded a certificate behind a revocation: err = %v", err)
	}
}

// Recovery is the one door open to someone with no live certificate. What is
// bounded per certificate is how many it has been given, not how many tries were
// made against it: the certificate is not a secret, and counting tries would let
// anyone who had seen it keep its device from recovering. X-Forwarded-For is the
// caller's to set and the fixture sets a new one on every request -- exactly a
// holder of the key who rotates it -- yet the certificates it can have issued
// run out. Enrolment is a different bucket and is untouched.
func TestRecoveryIsBoundedPerCertificateByWhatItHasBeenGiven(t *testing.T) {
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)
	f.server.SetEnrollRateLimit(time.Minute, 3)

	var codes []int
	for range 5 {
		req, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
		resp, _ := f.recover(t, req)
		codes = append(codes, resp.StatusCode)
	}
	want := []int{200, 200, 200, 429, 429}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf("recoveries answered %v, want %v: the key may have three certificates issued a window, from any address", codes, want)
		}
	}

	if _, enrolled := f.enroll(t, f.newToken(t, 1), "ANOTHER-MACHINE"); enrolled.DeviceID == "" {
		t.Error("enrolment failed after recoveries were throttled")
	}
}

// The other half: failed tries do not count against the certificate. Someone who
// has only seen it, and so cannot sign, must not be able to use up the real
// device's allowance.
func TestFailedRecoveryTriesDoNotSpendTheDevicesAllowance(t *testing.T) {
	f, cert, _ := enrolledAgo(t, 40*24*time.Hour)
	f.server.SetEnrollRateLimit(time.Minute, 3)

	someoneElse, _ := newCSR(t)
	for range 10 {
		req, _ := signedRecovery(t, cert, someoneElse) // wrong key: always refused
		if resp, _ := f.recover(t, req); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("a bad proof answered %d, want 403", resp.StatusCode)
		}
	}

	req, _ := signedRecovery(t, cert, cert.PrivateKey.(*ecdsa.PrivateKey))
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusOK {
		t.Errorf("the real device after ten bad tries by someone else = %d, want 200 (body %s)", resp.StatusCode, body)
	}
}

// Anything that is not a certificate this server issued is refused the same way,
// and says nothing about why.
func TestRecoveryRefusesACertificateThisServerDidNotIssue(t *testing.T) {
	f := newFixture(t)
	selfSigned := foreignClientCert(t)

	req, _ := signedRecovery(t, selfSigned, selfSigned.PrivateKey.(*ecdsa.PrivateKey))
	if resp, body := f.recover(t, req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("recover with a foreign certificate = %d, want 403 (body %s)", resp.StatusCode, body)
	}
	if resp, _ := f.post(t, f.client(), "/api/agent/v1/certificate/recover", map[string]any{"certificate": []byte("junk")}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("recover with junk = %d, want 403", resp.StatusCode)
	}
}

// foreignClientCert is a client certificate signed by an authority this server
// has never heard of, and so one it must not recover.
func foreignClientCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "rogue"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
