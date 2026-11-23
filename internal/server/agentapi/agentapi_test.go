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
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/agentapi"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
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
	commands *commands.Service
	events   *ingest.Service
	httpsrv  *httptest.Server
	rootPool *x509.CertPool
	tenant   store.Tenant
	reg      *metrics.Registry
	sealer   pki.Sealer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithClock(t, time.Now)
}

// newFixtureWithClock is newFixture with the enrollment service on a clock the
// test controls, so a device can be enrolled "weeks ago" and its certificate be
// genuinely expired by the time the TLS handshake checks it.
func newFixtureWithClock(t *testing.T, now func() time.Time) *fixture {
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

	svc := enrollment.New(env.DB, sealer, now, metrics.New())
	bundles := bundle.New(env.DB, sealer, time.Now)
	svc.SetSigningKeyProvider(bundles)
	events := ingest.New(env.DB, time.Now, metrics.New())
	cmds := commands.New(env.DB, time.Now)
	reg := metrics.New()
	server := agentapi.New(svc, bundles, events, cmds, env.DB, slog.New(slog.DiscardHandler), reg)

	serverCert, rootPool := selfSignedServerCert(t)

	srv := httptest.NewUnstartedServer(server)
	srv.TLS = server.TLSConfig(serverCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &fixture{
		env:      env,
		server:   server,
		bundles:  bundles,
		commands: cmds,
		events:   events,
		httpsrv:  srv,
		rootPool: rootPool,
		tenant:   env.NewTenant(t, "alpha-bank"),
		reg:      reg,
		sealer:   sealer,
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
		Subject:               pkix.Name{CommonName: "dssone-agent-listener"},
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
	req, err := http.NewRequest(http.MethodPost, f.httpsrv.URL+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	// A fresh value on every call, the same reason api.fixture.signIn's own
	// X-Forwarded-For is: every test in this package that enrolls shares one
	// listener on 127.0.0.1, and only checkEnrollRateLimit reads this header
	// (every other route this helper posts to ignores it), so this isolates
	// each test's /enroll rate-limit bucket from every other test's without
	// affecting any of the other endpoints f.post also drives.
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())

	resp, err := c.Do(req)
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
	}, "tests@example.invalid")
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
		EnrollmentToken: "dsdssone_ent_WRONG", MachineID: "M", Hostname: "h", OS: "windows", CSR: csr,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestEnrollRejectsAMalformedBody(t *testing.T) {
	f := newFixture(t)

	req, err := http.NewRequest(http.MethodPost, f.httpsrv.URL+"/api/agent/v1/enroll",
		bytes.NewReader([]byte("{not json")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	// See f.post's own comment: isolates this test's /enroll rate-limit
	// bucket from every other test that also hits /enroll.
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())

	resp, err := f.client().Do(req)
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

// TestHeartbeatRecordsTheAgentsMode: the agent says on every beat whether it is
// configured to monitor or enforce, and that is the only place the server can
// learn it. Before this was stored every device read as monitoring forever,
// which hid the fleet's real stance and left the rollout gate on enforcing
// devices with nothing to measure.
func TestHeartbeatRecordsTheAgentsMode(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-MODE")

	mode := func() string {
		t.Helper()
		devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
		if err != nil || len(devices) != 1 {
			t.Fatalf("list devices: %v (%d)", err, len(devices))
		}
		return devices[0].Mode
	}
	beat := func(m string) {
		t.Helper()
		resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{Mode: m})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("heartbeat(%q) = %d, body %s", m, resp.StatusCode, body)
		}
	}

	if got := mode(); got != "monitor" {
		t.Fatalf("mode after enrolment = %q, want monitor", got)
	}
	beat("enforce")
	if got := mode(); got != "enforce" {
		t.Fatalf("mode after an enforce heartbeat = %q, want enforce", got)
	}
	// An agent too old to say, or one sending nonsense, does not flip it.
	beat("")
	beat("block-everything")
	if got := mode(); got != "enforce" {
		t.Errorf("mode after empty/unknown heartbeats = %q, want enforce kept", got)
	}
	beat("monitor")
	if got := mode(); got != "monitor" {
		t.Errorf("mode after a monitor heartbeat = %q, want monitor", got)
	}
}

// TestUnknownClientCANeverAuthenticates covers an attacker who runs their own
// CA and signs a certificate naming a real device.
//
// The server advertises no acceptable CA names (TLSConfig), so Go's TLS client
// sends the certificate and the handshake fails on it; the stricter assertion
// lives in TestListenerVerifiesAgainstTheIssuingTenantCA. This one keeps the
// weaker property that holds whatever the client decides to send: what must
// never happen is an authenticated request.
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
	}, "tests@example.invalid")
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
	req, err := http.NewRequest(http.MethodPost, f.httpsrv.URL+"/api/agent/v1/enroll", bytes.NewReader(huge))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	// See f.post's own comment: isolates this test's /enroll rate-limit
	// bucket from every other test that also hits /enroll.
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())

	resp, err := f.client().Do(req)
	if err != nil {
		return // refused at the transport level is also an acceptable outcome
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusCreated {
		t.Error("an oversized enrollment body was accepted")
	}
}

// Every health field the agent sends has to survive the handler.
//
// This test exists because three of them did not. `shim_healthy`, `spool_bytes`
// and `uptime_seconds` were on the wire from the day the protocol was written,
// and the handler built its store.DeviceHealth without them -- so the agent
// computed them, serialised them, sent them over mTLS, and the control plane
// dropped them at the door. Nothing failed. Nothing could fail: no test looked.
//
// The store has its own tests for these columns and they all passed throughout,
// because a store test writes the struct directly and never goes through the
// handler that forgets to fill it in. Mutation testing found that gap by
// deleting the handler's assignment and watching the store suite stay green.
//
// So this asserts at the layer where the defect was: over the wire, through the
// handler, out of ListDevices.
func TestEveryReportedHealthFieldReachesTheDatabase(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0", BundleVersion: 7,
		Health: protocol.Health{
			ShimHealthy:    true,
			SpoolBytes:     9 << 20,
			UptimeSeconds:  3600,
			SpoolDepth:     12,
			Crashes:        2,
			VerdictTimeout: 3,
			ExtensionOK:    true,
			ContentVersion: 5,
			RSSBytes:       128 << 20,
			CPUPercent:     1.5,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	conn := f.env.AdminConn(t)
	var (
		shim, extension    bool
		spoolBytes, uptime int64
		crashes, timeouts  int64
		depth, contentVer  int
		rss                int64
		cpu                float64
	)
	if err := conn.QueryRow(context.Background(), `
		select health_shim_healthy, health_extension_ok,
		       health_spool_bytes, health_uptime_seconds,
		       health_crashes, health_verdict_timeouts,
		       health_spool_depth, health_content_version,
		       health_rss_bytes, health_cpu_percent
		from devices where tenant_id = $1`, f.tenant.ID,
	).Scan(&shim, &extension, &spoolBytes, &uptime, &crashes, &timeouts,
		&depth, &contentVer, &rss, &cpu); err != nil {
		t.Fatalf("read health: %v", err)
	}

	for _, c := range []struct {
		field string
		got   any
		want  any
	}{
		{"shim_healthy", shim, true},
		{"spool_bytes", spoolBytes, int64(9 << 20)},
		{"uptime_seconds", uptime, int64(3600)},
		{"crashes", crashes, int64(2)},
		{"verdict_timeouts", timeouts, int64(3)},
		{"spool_depth", depth, 12},
		{"extension_ok", extension, true},
		{"content_version", contentVer, 5},
		{"rss_bytes", rss, int64(128 << 20)},
		{"cpu_percent", cpu, 1.5},
	} {
		if c.got != c.want {
			t.Errorf("%s reached the database as %v, want %v; the handler is dropping it",
				c.field, c.got, c.want)
		}
	}
}

// --- Events the endpoint discarded ----------------------------------------
//
// Spool.OverflowCount exists because a full spool throws telemetry away, and its
// predecessor's comment said the count was "reported once when connectivity
// returns, so the server learns that this device lost telemetry rather than
// silently having a gap. A gap nobody knows about is the worst outcome." The
// function had no caller outside the spool's own tests, so the outcome it
// called the worst one was the one the product shipped.

func TestDiscardedEventsReachTheDatabaseAndAccumulate(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	beat := func(dropped int) {
		t.Helper()
		resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{
			AgentVersion: "1.0.0",
			Health:       protocol.Health{EventsDropped: dropped},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body %s", resp.StatusCode, body)
		}
	}

	beat(7)
	if got := f.droppedTotal(t); got != 7 {
		t.Fatalf("stored %d, want 7", got)
	}

	// A delta, not a total: the agent's own counter resets when it restarts, so
	// the server has to add. Storing the latest figure would make a device that
	// lost a hundred events and then restarted read as having lost none.
	beat(5)
	if got := f.droppedTotal(t); got != 12 {
		t.Fatalf("stored %d after a second report of 5, want 12 — the column is "+
			"being assigned rather than accumulated", got)
	}

	// An ordinary heartbeat from a healthy device does not disturb the record.
	beat(0)
	if got := f.droppedTotal(t); got != 12 {
		t.Fatalf("stored %d after a clean heartbeat, want 12", got)
	}
}

// The column is a record of loss, and an endpoint is a program on somebody's
// laptop. A negative delta would let one subtract its way back to a clean sheet.
func TestADeviceCannotEraseItsOwnRecordOfLoss(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	for _, dropped := range []int{40, -100} {
		resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{
			AgentVersion: "1.0.0",
			Health:       protocol.Health{EventsDropped: dropped},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body %s", resp.StatusCode, body)
		}
	}

	if got := f.droppedTotal(t); got != 40 {
		t.Fatalf("stored %d, want 40: a negative report moved the total", got)
	}
}

// And the fleet-wide series, which is what an operator alerts on. The console's
// device list answers "which endpoints"; this answers "is the fleet losing
// data", which is the question nobody is at a console to ask.
func TestDiscardedEventsAreCountedFleetWide(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0",
		Health:       protocol.Health{EventsDropped: 9},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	scrape := f.reg.Render()
	if !strings.Contains(scrape, "dssone_endpoint_events_dropped_total 9") {
		t.Fatalf("the fleet counter did not move:\n%s", scrape)
	}
	// No tenant or device in the labels, per the rule in the metrics package.
	for _, forbidden := range []string{f.tenant.ID.String(), "device", "tenant"} {
		if strings.Contains(scrape, forbidden) {
			t.Errorf("%q appears in the scrape:\n%s", forbidden, scrape)
		}
	}
}

func (f *fixture) droppedTotal(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select health_events_dropped from devices where tenant_id = $1`,
		f.tenant.ID).Scan(&n); err != nil {
		t.Fatalf("read health_events_dropped: %v", err)
	}
	return n
}

// And the console can see it. The columns are written by the heartbeat handler
// and read by ListDevices, and a mutation blanking them in the read query
// survived every other test here: the store suite asserts what was written, the
// handler suite asserted the database, and nothing asked what the device list
// actually returns.
func TestTheDeviceListReportsSpoolStateAndLoss(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0",
		Health: protocol.Health{
			SpoolDepth: 41, SpoolBytes: 9 << 20, EventsDropped: 17,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("got %d devices, want 1", len(devices))
	}

	got := devices[0]
	if got.SpoolDepth != 41 {
		t.Errorf("SpoolDepth = %d, want 41", got.SpoolDepth)
	}
	if got.SpoolBytes != 9<<20 {
		t.Errorf("SpoolBytes = %d, want %d", got.SpoolBytes, 9<<20)
	}
	if got.EventsDropped != 17 {
		t.Errorf("EventsDropped = %d, want 17 — the console would show this device "+
			"as healthy while it has thrown away seventeen events", got.EventsDropped)
	}
}

// An endpoint that is not verifying us says so, and the console can see it.
//
// The setting is written once at enrollment and survives every restart, so
// without this the only way to find out is to read config.json on each machine.
func TestAnEndpointNotVerifyingUsIsVisibleInTheFleet(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0",
		Health:       protocol.Health{InsecureTransport: true},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 || !devices[0].InsecureTransport {
		t.Fatalf("the device list does not report the endpoint as unverifying: %+v",
			devices)
	}
}

// And it stops reporting it once the machine is re-enrolled properly. A latched
// flag would leave an alarm nobody can clear, which is an alarm people learn to
// dismiss.
func TestTheFlagClearsWhenTheEndpointStartsVerifying(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	for _, insecure := range []bool{true, false} {
		resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{
			AgentVersion: "1.0.0",
			Health:       protocol.Health{InsecureTransport: insecure},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body %s", resp.StatusCode, body)
		}
	}

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if devices[0].InsecureTransport {
		t.Fatal("the flag latched on: a device that was fixed still reports as " +
			"unverifying, so the alarm can never be cleared")
	}
}

// --- Client certificate verification without a client-CA pool ------------

// The listener used to hand crypto/tls a pool of every tenant CA, and
// crypto/tls named each of them in the CertificateRequest. The protocol caps
// that list at 65535 bytes; past roughly 700 tenants every handshake failed
// with "cryptobyte: pending child length 65596 exceeds 2-byte length prefix",
// which on a shared control plane is every agent of every tenant going dark
// at once. The listener now verifies against the one tenant CA the presented
// certificate's issuer names and advertises nothing.
//
// Three properties, over a real handshake, with two tenants' CAs in the
// database: a certificate from one tenant verifies, a certificate from a CA
// the database has never seen is refused at the handshake, and a connection
// with no certificate at all still reaches the enrollment handler.
func TestListenerVerifiesAgainstTheIssuingTenantCA(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(ctx, store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}, "tests@example.invalid")
	if err != nil {
		t.Fatalf("create token for tenant B: %v", err)
	}
	certA, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, _ := f.enroll(t, tokenB, "MACHINE-B")

	// Tenant A's certificate verifies, with tenant B's CA also trusted.
	resp, body := f.post(t, f.client(certA), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat with tenant A's certificate = %d, body %s", resp.StatusCode, body)
	}
	resp, body = f.post(t, f.client(certB), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat with tenant B's certificate = %d, body %s", resp.StatusCode, body)
	}

	// A certificate from a CA that is not any tenant's fails the handshake,
	// not the request: the client never gets an HTTP response.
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
	rogue := f.client(tls.Certificate{
		Certificate: [][]byte{forged.DER}, PrivateKey: key, Leaf: forged.Certificate,
	})
	if resp, err := rogue.Post(f.httpsrv.URL+"/api/agent/v1/heartbeat", "application/json",
		bytes.NewReader([]byte("{}"))); err == nil {
		resp.Body.Close()
		t.Fatalf("the handshake completed with a certificate from an unknown CA "+
			"(status %d); it must be refused before any handler runs", resp.StatusCode)
	} else if !strings.Contains(err.Error(), "bad certificate") {
		t.Fatalf("handshake error = %v, want the server's bad_certificate alert", err)
	}

	// No certificate: the handshake completes and enrollment answers. A bad
	// token is the cheapest proof that the handler, not the listener, decided.
	resp, body = f.post(t, f.client(), "/api/agent/v1/enroll", protocol.EnrollRequest{
		EnrollmentToken: "dssone_not-a-token", MachineID: "MACHINE-C", CSR: csrDER,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("enroll without a certificate = %d, body %s: want the handler's 403, "+
			"which proves the listener let a certificate-less connection through",
			resp.StatusCode, body)
	}
}

// TestCertificateRequestAdvertisesNoCAs pins the mechanism behind the test
// above: the server's CertificateRequest carries no certificate_authorities.
// The list is what overflowed, and a future change that sets ClientCAs again
// -- in any ClientAuth mode -- reintroduces the overflow at the same tenant
// count while every other test in this file keeps passing.
func TestCertificateRequestAdvertisesNoCAs(t *testing.T) {
	f := newFixture(t)
	// At least one tenant CA exists, so an advertised list would be non-empty.
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	var (
		asked        bool
		acceptableCA [][]byte
	)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: f.rootPool,
				GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					asked = true
					acceptableCA = cri.AcceptableCAs
					return &cert, nil
				},
			},
		},
	}

	resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat = %d, body %s", resp.StatusCode, body)
	}
	if !asked {
		t.Fatal("the server never requested a client certificate")
	}
	if len(acceptableCA) != 0 {
		t.Fatalf("the CertificateRequest names %d acceptable CAs; it must name none, "+
			"because the list is capped at 65535 bytes and overflows at a few "+
			"hundred tenants", len(acceptableCA))
	}
}

// TestHandshakeSurvivesMoreTenantCAsThanACertificateRequestCanName is the
// overflow itself, reproduced: enough tenant CAs that their subject names
// alone exceed the 65535-byte certificate_authorities field. With the old pool
// this fails at the first handshake; it does not depend on the database being
// one that many test runs have filled.
func TestHandshakeSurvivesMoreTenantCAsThanACertificateRequestCanName(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// Each subject is "CN=Dataspace DLP Issuing CA <uuid>, O=Dataspace
	// Security", about 110 bytes encoded; 700 of them is past the cap.
	var subjectBytes int
	for i := 0; i < 700; i++ {
		tenant := f.env.NewTenant(t, "crowd")
		ca, err := f.service(t).EnsureCA(ctx, tenant.ID)
		if err != nil {
			t.Fatalf("ensure ca for tenant %d: %v", i, err)
		}
		parsed, err := x509.ParseCertificate(ca.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		subjectBytes += len(parsed.RawSubject)
	}
	if subjectBytes <= 65535 {
		t.Fatalf("the CA subjects total %d bytes, which fits the 65535-byte field; "+
			"the test no longer reproduces the overflow", subjectBytes)
	}
	f.server.RefreshCAPool()

	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat with %d tenant CAs trusted = %d, body %s", 701, resp.StatusCode, body)
	}
}

// An agent installed for one user, without administrator rights, says so on
// every heartbeat, and the fleet shows it; reinstalled as a system service, the
// next heartbeat clears it.
func TestAPerUserInstallIsVisibleInTheFleetAndClears(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	for _, user := range []bool{true, false} {
		resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{
			AgentVersion: "1.0.0",
			Health:       protocol.Health{UserMode: user},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body %s", resp.StatusCode, body)
		}
		devices, err := f.env.DB.ListDevices(context.Background(), f.tenant.ID)
		if err != nil {
			t.Fatalf("list devices: %v", err)
		}
		if len(devices) != 1 || devices[0].UserMode != user {
			t.Fatalf("after a heartbeat with user_mode=%t the device list says %+v", user, devices)
		}
	}
}
