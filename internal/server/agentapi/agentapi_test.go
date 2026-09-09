package agentapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/dataspace-security/dlp/internal/server/agentapi"
	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
	"github.com/google/uuid"
)

// These tests drive a real TLS listener. The point is to exercise the handshake
// itself: whether a client certificate verifies, and what the server makes of
// it, are properties of the tls.Config, and a fabricated ConnectionState would
// not test either.

type fixture struct {
	env      *storetest.Env
	server   *agentapi.Server
	bundles  *bundle.Service
	httpsrv  *httptest.Server
	rootPool *x509.CertPool
	tenant   store.Tenant
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := storetest.Start(t)

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}

	svc := enrollment.New(env.DB, sealer, time.Now)
	bundles := bundle.New(env.DB, sealer, time.Now)
	svc.SetSigningKeyProvider(bundles)
	events := ingest.New(env.DB, time.Now)
	server := agentapi.New(svc, bundles, events, env.DB, slog.New(slog.DiscardHandler))

	serverCert, rootPool := selfSignedServerCert(t)

	srv := httptest.NewUnstartedServer(server)
	srv.TLS = server.TLSConfig(serverCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &fixture{
		env:      env,
		server:   server,
		bundles:  bundles,
		httpsrv:  srv,
		rootPool: rootPool,
		tenant:   env.NewTenant(t, "alpha-bank"),
	}
}

// selfSignedServerCert produces a listener certificate for 127.0.0.1 and a pool
// that trusts it.
func selfSignedServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dlp-agent-listener"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

// client returns an HTTPS client, optionally presenting a client certificate.
func (f *fixture) client(clientCerts ...tls.Certificate) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      f.rootPool,
				Certificates: clientCerts,
			},
		},
	}
}

func (f *fixture) post(t *testing.T, c *http.Client, path string, body any) (*http.Response, []byte) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(f.httpsrv.URL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp, buf.Bytes()
}

func (f *fixture) newToken(t *testing.T, maxUses int) string {
	t.Helper()
	plaintext, _, err := f.service(t).CreateToken(context.Background(), store.EnrollmentToken{
		TenantID: f.tenant.ID, MaxUses: maxUses, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	return plaintext
}

// service reaches the same Service the server uses. Tokens must be created
// through it because each fixture has its own key encryption key.
func (f *fixture) service(t *testing.T) *enrollment.Service {
	t.Helper()
	return f.server.Service()
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

// enroll performs a real enrollment over TLS with no client certificate, and
// returns the credential the agent would then persist.
func (f *fixture) enroll(t *testing.T, token, machineID string) (tls.Certificate, protocol.EnrollResponse) {
	t.Helper()

	key, csr := newCSR(t)
	resp, body := f.post(t, f.client(), "/api/agent/v1/enroll", protocol.EnrollRequest{
		EnrollmentToken: token,
		MachineID:       machineID,
		Hostname:        machineID + ".bank.example",
		OS:              "windows",
		OSVersion:       "11",
		AgentVersion:    "1.0.0",
		CSR:             csr,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll: status %d, body %s", resp.StatusCode, body)
	}

	var out protocol.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode enroll response: %v (body %s)", err, body)
	}

	leaf, err := x509.ParseCertificate(out.Certificate)
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{out.Certificate},
		PrivateKey:  key,
		Leaf:        leaf,
	}, out
}

// --- Enrollment over TLS --------------------------------------------------

func TestEnrollWorksWithoutAClientCertificate(t *testing.T) {
	f := newFixture(t)
	_, resp := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	if resp.DeviceID == "" {
		t.Error("no device id in the enrollment response")
	}
	if len(resp.Certificate) == 0 || len(resp.CAChain) == 0 {
		t.Error("enrollment response is missing the certificate or the CA chain")
	}
}

func TestEnrollRejectsABadToken(t *testing.T) {
	f := newFixture(t)
	_, csr := newCSR(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/enroll", protocol.EnrollRequest{
		EnrollmentToken: "dsdlp_ent_WRONG", MachineID: "M", Hostname: "h", OS: "windows", CSR: csr,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestEnrollRejectsAMalformedBody(t *testing.T) {
	f := newFixture(t)

	resp, err := f.client().Post(f.httpsrv.URL+"/api/agent/v1/enroll",
		"application/json", bytes.NewReader([]byte("{not json")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// --- Authenticated routes -------------------------------------------------

// TestHeartbeatRequiresAClientCertificate: the enrollment route is the only one
// reachable without one.
func TestHeartbeatRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 without a client certificate", resp.StatusCode)
	}
}

func TestHeartbeatSucceedsWithTheEnrolledCertificate(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0", BundleVersion: 7,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	var out struct {
		RenewCertificate bool      `json:"renew_certificate"`
		CertNotAfter     time.Time `json:"cert_not_after"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.RenewCertificate {
		t.Error("a freshly enrolled agent was told to renew immediately")
	}

	// The heartbeat landed on the right device row.
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("got %d devices, want 1", len(devices))
	}
	if devices[0].ID.String() != enrolled.DeviceID {
		t.Errorf("device %v does not match the enrolled id %s", devices[0].ID, enrolled.DeviceID)
	}
	if devices[0].LastSeenAt == nil {
		t.Error("last_seen_at was not recorded")
	}
	if devices[0].BundleVersion != 7 {
		t.Errorf("bundle version = %d, want 7", devices[0].BundleVersion)
	}
}

// TestUnknownClientCANeverAuthenticates covers an attacker who runs their own
// CA and signs a certificate naming a real device.
//
// There are two acceptable outcomes and which one occurs is not under our
// control: the server advertises its acceptable CA names in the certificate
// request, and Go's TLS client declines to send a certificate that matches none
// of them — so the handshake may succeed with no client certificate at all and
// the request is then refused by the handler. If the client does send it, the
// handshake fails. What must never happen is an authenticated request.
func TestUnknownClientCANeverAuthenticates(t *testing.T) {
	f := newFixture(t)
	// Ensure at least one real tenant CA exists, so the rejection is about this
	// certificate rather than about an empty trust pool.
	f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.server.RefreshCAPool()

	rogueCA, err := pki.NewCA("rogue", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, csrDER := newCSR(t)
	csr, err := pki.ParseCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := rogueCA.IssueDeviceCert(csr, pki.DeviceIdentity{
		TenantID: f.tenant.ID, DeviceID: store.NewID(),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	client := f.client(tls.Certificate{
		Certificate: [][]byte{forged.DER}, PrivateKey: key, Leaf: forged.Certificate,
	})
	resp, err := client.Post(f.httpsrv.URL+"/api/agent/v1/heartbeat", "application/json",
		bytes.NewReader([]byte("{}")))
	if err != nil {
		return // handshake refused: the strongest outcome
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 — a certificate from an unknown CA authenticated", resp.StatusCode)
	}
}

// TestRevokedCertificateIsRejectedAfterTheHandshake: revocation is enforced by
// the application, because the certificate itself remains cryptographically
// valid until it expires. The handshake succeeds; the request does not.
func TestRevokedCertificateIsRejectedAfterTheHandshake(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	deviceID, err := uuid.Parse(enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.RevokeDeviceCertificates(
		context.Background(), f.tenant.ID, deviceID, "device lost"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	resp, _ := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 for a revoked certificate", resp.StatusCode)
	}
}

// --- Renewal --------------------------------------------------------------

func TestRenewOverMTLS(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	newKey, csr := newCSR(t)
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/certificate/renew",
		map[string]any{"csr": csr})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	var out protocol.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	leaf, err := x509.ParseCertificate(out.Certificate)
	if err != nil {
		t.Fatalf("parse renewed certificate: %v", err)
	}

	// The renewed certificate works for the next request.
	renewed := tls.Certificate{Certificate: [][]byte{out.Certificate}, PrivateKey: newKey, Leaf: leaf}
	if resp, _ := f.post(t, f.client(renewed), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); resp.StatusCode != http.StatusOK {
		t.Errorf("heartbeat with the renewed certificate = %d, want 200", resp.StatusCode)
	}

	// And the superseded one does not.
	if resp, _ := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("heartbeat with the superseded certificate = %d, want 401", resp.StatusCode)
	}
}

func TestRenewRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)
	_, csr := newCSR(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/certificate/renew", map[string]any{"csr": csr})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// --- Tenant separation ----------------------------------------------------

// TestOneTenantsAgentCannotActAsAnother: two tenants, two CAs, two agents. Each
// certificate resolves to its own tenant's device, and the heartbeat lands on
// that tenant's row only.
func TestOneTenantsAgentCannotActAsAnother(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(ctx, store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create token for tenant B: %v", err)
	}

	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, enrolledB := f.enroll(t, tokenB, "MACHINE-B")
	f.server.RefreshCAPool()

	if enrolledA.DeviceID == enrolledB.DeviceID {
		t.Fatal("two tenants' agents were given the same device id")
	}

	for _, c := range []tls.Certificate{certA, certB} {
		if resp, _ := f.post(t, f.client(c), "/api/agent/v1/heartbeat", protocol.Heartbeat{}); resp.StatusCode != http.StatusOK {
			t.Fatalf("heartbeat = %d, want 200", resp.StatusCode)
		}
	}

	devicesA, err := f.env.DB.ListDevices(ctx, f.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	devicesB, err := f.env.DB.ListDevices(ctx, tenantB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(devicesA) != 1 || len(devicesB) != 1 {
		t.Fatalf("tenant A has %d devices and tenant B has %d, want 1 each",
			len(devicesA), len(devicesB))
	}
	if devicesA[0].ID.String() != enrolledA.DeviceID {
		t.Error("tenant A's device row does not match the agent that enrolled into it")
	}
	if devicesB[0].ID.String() != enrolledB.DeviceID {
		t.Error("tenant B's device row does not match the agent that enrolled into it")
	}
}

// --- Limits ---------------------------------------------------------------

func TestOversizedBodyIsRefused(t *testing.T) {
	f := newFixture(t)

	huge := bytes.Repeat([]byte("a"), 128<<10)
	resp, err := f.client().Post(f.httpsrv.URL+"/api/agent/v1/enroll",
		"application/json", bytes.NewReader(huge))
	if err != nil {
		return // refused at the transport level is also an acceptable outcome
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusCreated {
		t.Error("an oversized enrollment body was accepted")
	}
}
