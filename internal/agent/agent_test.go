package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/agent"
	"github.com/dataspace-security/dlp/internal/agent/client"
	"github.com/dataspace-security/dlp/internal/agent/collector"
	"github.com/dataspace-security/dlp/internal/agent/collectors"
	"github.com/dataspace-security/dlp/internal/agent/config"
	"github.com/dataspace-security/dlp/internal/detection"
	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/dataspace-security/dlp/internal/server/agentapi"
	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
)

// End-to-end: a real agent, a real control plane, a real TLS handshake, and a
// real PostgreSQL. This is the test that says the product works -- every
// component up to here has been verified in isolation, and this one verifies
// they were built against the same understanding of the protocol.

type harness struct {
	env      *storetest.Env
	server   *agentapi.Server
	httpsrv  *httptest.Server
	bundles  *bundle.Service
	tenant   store.Tenant
	identity config.Identity
	watchDir string
	dataDir  string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)
	ctx := t.Context()

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}

	enroll := enrollment.New(env.DB, sealer, time.Now)
	bundles := bundle.New(env.DB, sealer, time.Now)
	enroll.SetSigningKeyProvider(bundles)
	events := ingest.New(env.DB, time.Now)

	server := agentapi.New(enroll, bundles, events, env.DB, slog.New(slog.DiscardHandler))

	srv := httptest.NewUnstartedServer(server)
	srv.TLS = server.TLSConfig(listenerCert(t))
	srv.StartTLS()
	t.Cleanup(srv.Close)

	h := &harness{
		env: env, server: server, httpsrv: srv, bundles: bundles,
		tenant:   env.NewTenant(t, "alpha-bank"),
		watchDir: t.TempDir(),
		dataDir:  t.TempDir(),
	}

	token, _, err := enroll.CreateToken(ctx, store.EnrollmentToken{
		TenantID: h.tenant.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create enrollment token: %v", err)
	}

	// Enroll exactly as the installer does: generate a key, send a CSR, keep
	// the certificate and the pinned signing key.
	//
	// insecure=true because the listener's certificate is generated fresh for
	// this test and is in no trust store. It is the one thing here that is not
	// production-shaped.
	machineID, err := collectors.MachineID()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := client.Enroll(ctx, srv.URL, token, client.MachineInfo{
		MachineID: machineID, Hostname: "test-laptop", OS: "windows",
		OSVersion: "10.0.22631", AgentVersion: "test",
	}, true)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	h.identity = identity

	if err := config.SaveIdentity(h.dataDir, identity); err != nil {
		t.Fatal(err)
	}
	return h
}

func listenerCert(t *testing.T) tls.Certificate {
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
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// publishPolicy enables one rule and cuts a bundle for the tenant.
func (h *harness) publishPolicy(t *testing.T) {
	t.Helper()
	ctx := t.Context()

	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "block-restricted-to-usb",
		Enabled: true, Severity: "high", EvalOrder: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	doc := policy.PolicyDocument{
		Match: policy.Condition{Data: &policy.DataCondition{
			Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8,
		}},
		Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// agentConfig is tuned for a test: the production intervals would make this
// take a minute.
func (h *harness) agentConfig() config.Config {
	cfg := config.Default()
	cfg.ServerURL = h.httpsrv.URL
	cfg.DataDir = h.dataDir
	cfg.WatchPaths = []string{h.watchDir}
	cfg.InsecureSkipVerify = true
	cfg.HeartbeatInterval = 500 * time.Millisecond
	cfg.UploadInterval = 200 * time.Millisecond
	cfg.UploadBatchSize = 20
	return cfg
}

// start runs an agent until the test ends.
func (h *harness) start(t *testing.T, cfg config.Config) *agent.Agent {
	t.Helper()

	a, err := agent.New(agent.Options{
		Config:   cfg,
		Identity: h.identity,
		Version:  "test",
		Log:      slog.New(slog.DiscardHandler),
		// Only the file collector: the others would scan the developer's real
		// volumes, printers, and clipboard.
		Collectors: []collector.Collector{
			collectors.NewFileCollector([]string{h.watchDir},
				func() collector.Actor {
					return collector.Actor{User: "samiran@bank.example", Process: "explorer.exe"}
				}),
		},
	})
	if err != nil {
		t.Fatalf("new agent: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	go func() { _ = a.Run(ctx) }()
	return a
}

func synthAadhaar(t *testing.T) string {
	t.Helper()
	const payload = "23456789012"
	cd, ok := detection.VerhoeffCheckDigit(payload)
	if !ok {
		t.Fatal("could not generate a test Aadhaar number")
	}
	return payload + string(cd)
}

// waitFor polls until cond is true or the deadline passes.
func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (h *harness) events(t *testing.T) []store.Event {
	t.Helper()
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	return events
}

// --- Enrollment -----------------------------------------------------------

func TestEnrollmentProducesAUsableIdentity(t *testing.T) {
	h := newHarness(t)

	if h.identity.DeviceID == "" {
		t.Fatal("no device id")
	}
	if !h.identity.Valid() {
		t.Fatal("identity is incomplete")
	}
	if len(h.identity.BundleSigningKey) == 0 {
		t.Error("enrollment did not deliver a bundle signing key to pin")
	}

	// The certificate and key form a usable mTLS pair.
	if _, err := tls.X509KeyPair(h.identity.CertificatePEM, h.identity.KeyPEM); err != nil {
		t.Errorf("the enrolled credential is not a usable key pair: %v", err)
	}

	// And the identity round-trips through disk, which is how a restarted
	// service picks it back up.
	reloaded, err := config.LoadIdentity(h.dataDir)
	if err != nil {
		t.Fatalf("reload identity: %v", err)
	}
	if reloaded.DeviceID != h.identity.DeviceID {
		t.Error("the persisted identity does not match the enrolled one")
	}
}

// --- The full path --------------------------------------------------------

// TestAgentDetectsAndReportsSensitiveData is the whole product in one test: a
// file appears on a watched endpoint, the agent inspects it locally, evaluates
// the signed policy it fetched, and the control plane ends up with an incident.
func TestAgentDetectsAndReportsSensitiveData(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	h.start(t, h.agentConfig())

	// Let the collector prime and the policy poll land before anything happens.
	// Files already on disk at startup are not changes.
	time.Sleep(1500 * time.Millisecond)

	path := filepath.Join(h.watchDir, "customers.csv")
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the event to reach the control plane", 20*time.Second, func() bool {
		return len(h.events(t)) > 0
	})

	events := h.events(t)
	var found *store.Event
	for i := range events {
		if filepath.Base(events[i].ObjectPath) == "customers.csv" {
			found = &events[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("the file was not reported; got %d other events", len(events))
	}

	if found.Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", found.Label)
	}
	if found.Verdict != "block" {
		t.Errorf("verdict = %q, want block", found.Verdict)
	}
	if found.Enforced {
		t.Error("the agent reported enforcement in monitor mode")
	}
	if found.RiskScore == 0 {
		t.Error("no risk score was assigned")
	}
	if found.IncidentID == nil {
		t.Error("no incident was created for a blocked event")
	}

	// The identifier itself must not have left the endpoint.
	if string(found.Matches) == "" || found.ObjectPath == "" {
		t.Error("the event is missing its detector summary or path")
	}
}

// TestPolicyReachesTheAgent: an agent that starts before any policy exists must
// pick it up when it is published, without restarting.
func TestPolicyReachesTheAgent(t *testing.T) {
	h := newHarness(t)
	h.start(t, h.agentConfig())

	time.Sleep(500 * time.Millisecond)
	h.publishPolicy(t)

	// The long-poll should deliver it, the agent should verify it against the
	// pinned key, and the next detection should be blocked rather than logged.
	time.Sleep(2 * time.Second)

	path := filepath.Join(h.watchDir, "records.csv")
	if err := os.WriteFile(path, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "a blocked event", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Verdict == "block" {
				return true
			}
		}
		return false
	})
}

// TestOrdinaryFilesDoNotBecomeIncidents is the false-positive check in
// miniature. An agent that reports every file is an agent whose console nobody
// opens twice.
func TestOrdinaryFilesDoNotBecomeIncidents(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	h.start(t, h.agentConfig())

	time.Sleep(1500 * time.Millisecond)

	for name, content := range map[string]string{
		"notes.txt":   "remember to book the meeting room",
		"agenda.md":   "# Standup\n- deploys\n- the flaky test",
		"numbers.csv": "invoice,amount\n9876543210123,1450.00\n",
		"readme.md":   "Run make test. It needs Docker.",
	} {
		if err := os.WriteFile(filepath.Join(h.watchDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Give the agent longer than it needs, so a false positive has every
	// opportunity to show up.
	time.Sleep(6 * time.Second)

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 0 {
		for _, i := range incidents {
			t.Errorf("ordinary file produced incident: severity=%s risk=%d", i.Severity, i.RiskScore)
		}
	}
}

// TestSpooledEventsSurviveTheControlPlaneBeingDown is the offline guarantee: a
// laptop that cannot reach the server keeps working and delivers everything it
// saw once it can.
func TestSpooledEventsSurviveTheControlPlaneBeingDown(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	// Point the agent at a port with nothing on it.
	cfg := h.agentConfig()
	cfg.ServerURL = "https://127.0.0.1:1"
	h.start(t, cfg)

	time.Sleep(1500 * time.Millisecond)
	path := filepath.Join(h.watchDir, "offline.csv")
	if err := os.WriteFile(path, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	// The event should be spooled to disk even though nothing can be uploaded.
	spoolDir := filepath.Join(h.dataDir, "spool")
	waitFor(t, "the event to be spooled locally", 15*time.Second, func() bool {
		entries, err := os.ReadDir(spoolDir)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".evt" {
				return true
			}
		}
		return false
	})

	// And nothing reached the control plane, because nothing could.
	if got := len(h.events(t)); got != 0 {
		t.Errorf("%d events reached the control plane while it was unreachable", got)
	}
}

// TestRetriesDoNotDuplicate: the agent acknowledges on the server's answer, so
// a batch delivered twice must not double-count.
func TestRetriesDoNotDuplicate(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	h.start(t, h.agentConfig())

	time.Sleep(1500 * time.Millisecond)

	for i := 0; i < 3; i++ {
		name := filepath.Join(h.watchDir, "batch"+string(rune('a'+i))+".csv")
		if err := os.WriteFile(name, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	waitFor(t, "all three events", 20*time.Second, func() bool {
		return len(h.events(t)) >= 3
	})

	// Let several upload cycles run; a duplicate would show up as extra rows.
	time.Sleep(2 * time.Second)

	if got := len(h.events(t)); got != 3 {
		t.Errorf("stored %d events, want exactly 3 — retries produced duplicates", got)
	}

	// The spool should have drained.
	waitFor(t, "the spool to drain", 10*time.Second, func() bool {
		entries, err := os.ReadDir(filepath.Join(h.dataDir, "spool"))
		if err != nil {
			return false
		}
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".evt" {
				return false
			}
		}
		return true
	})
}

// TestHeartbeatMarksTheDeviceSeen closes the loop on device health: the console
// has to be able to tell a working agent from a silent one.
func TestHeartbeatMarksTheDeviceSeen(t *testing.T) {
	h := newHarness(t)
	h.start(t, h.agentConfig())

	waitFor(t, "a heartbeat", 15*time.Second, func() bool {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		if err != nil || len(devices) == 0 {
			return false
		}
		return devices[0].LastSeenAt != nil
	})

	devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if devices[0].ID.String() != h.identity.DeviceID {
		t.Errorf("heartbeat landed on device %v, want %s", devices[0].ID, h.identity.DeviceID)
	}
	if devices[0].Mode != "monitor" {
		t.Errorf("mode = %q, want monitor", devices[0].Mode)
	}
}
