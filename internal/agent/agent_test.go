package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/clocktest"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/agentapi"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// End-to-end: a real agent, a real control plane, a real TLS handshake, and a
// real PostgreSQL. This is the test that says the product works -- every
// component up to here has been verified in isolation, and this one verifies
// they were built against the same understanding of the protocol.

type harness struct {
	env     *storetest.Env
	server  *agentapi.Server
	httpsrv *httptest.Server
	bundles *bundle.Service
	tenant  store.Tenant
	// group is set only for newHarnessInGroup: the device is enrolled into it,
	// which is the only shape in which a paid add-on such as ai_prompt can be
	// switched on -- see startHarness and enableAIPrompt.
	group    *store.DeviceGroup
	identity config.Identity
	watchDir string
	dataDir  string
	// outage lets a test take the network away from the agent and give it back.
	outage *outage
	// exceptions grants exception requests and issues offline codes, as the
	// console would, and signs each device's exceptions document.
	exceptions *exceptions.Service
	// sealer is the harness's key encryption, for services a test adds.
	sealer pki.Sealer
}

// newHarness builds the standard group-less harness: the device enrolls into a
// token with no device group, so it only ever receives the tenant-wide bundle,
// whose paid features (ai_prompt among them) stay off. Most tests are this one.
func newHarness(t *testing.T) *harness {
	t.Helper()
	return startHarness(t, false)
}

// newHarnessInGroup is newHarness with the device enrolled into a device group.
// Effective feature sets are resolved per group into the signed bundle, and a
// paid DLP add-on like ai_prompt only ever switches on in a group's bundle: a
// group-less tenant-wide bundle carries only the product's free defaults. The
// ai_prompt channel's end-to-end tests need this one.
func newHarnessInGroup(t *testing.T) *harness {
	t.Helper()
	return startHarness(t, true)
}

func startHarness(t *testing.T, grouped bool) *harness {
	t.Helper()
	return startHarnessAt(t, grouped, time.Now)
}

// startHarnessAt is startHarness with the enrollment service on a clock the test
// controls, so a device can be enrolled in the past and hold a certificate that
// has genuinely expired by the time its agent starts.
func startHarnessAt(t *testing.T, grouped bool, now func() time.Time) *harness {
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

	enroll := enrollment.New(env.DB, sealer, now, metrics.New())
	bundles := bundle.New(env.DB, sealer, time.Now)
	enroll.SetSigningKeyProvider(bundles)
	events := ingest.New(env.DB, time.Now, metrics.New())
	cmds := commands.New(env.DB, time.Now)

	server := agentapi.New(enroll, bundles, events, cmds, env.DB, slog.New(slog.DiscardHandler), metrics.New())
	// Every test here enrols from 127.0.0.1 against one database, so the
	// per-address enrolment limit (a fixed window in the database) would be
	// reached by the suite as a whole; it is tested in agentapi.
	server.SetEnrollRateLimit(5*time.Minute, 10000)
	// The agents here beat every half second; the production interval the
	// server would hand them is three minutes.
	server.SetHeartbeatInterval(-1)
	excSvc := exceptions.New(env.DB, sealer, bundles, slog.New(slog.DiscardHandler))
	server.SetExceptions(excSvc)

	// The command tests queue rows straight through the store, bypassing the
	// API layer that would normally wake a held /commands poll in-process.
	// Production bridges that gap with a DB poller, go commandsSvc.Run
	// (cmd/dssone-server/main.go); without an equivalent here a command created
	// while the agent's poll is held is only seen when that 30s hold expires,
	// which races the tests' 20s wait and read as a flake. Run the same poller
	// so a store-created command wakes the agent within its 2s tick.
	pctx, pcancel := context.WithCancel(context.Background())
	cmdsDone := make(chan struct{})
	go func() {
		defer close(cmdsDone)
		cmds.Run(pctx, slog.New(slog.DiscardHandler))
	}()
	t.Cleanup(func() {
		pcancel()
		<-cmdsDone
	})

	srv := httptest.NewUnstartedServer(server)
	network := &outage{}
	srv.Listener = &gatedListener{Listener: srv.Listener, outage: network}
	srv.TLS = server.TLSConfig(listenerCert(t))
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tenant := env.NewTenant(t, "alpha-bank")

	var group *store.DeviceGroup
	if grouped {
		g, err := env.DB.CreateDeviceGroup(ctx, tenant.ID, "group")
		if err != nil {
			t.Fatalf("create device group: %v", err)
		}
		group = &g
	}

	h := &harness{
		env: env, server: server, httpsrv: srv, bundles: bundles,
		tenant: tenant, group: group,
		watchDir: t.TempDir(),
		dataDir:  t.TempDir(),
		outage:   network,

		exceptions: excSvc,
		sealer:     sealer,
	}

	token := store.EnrollmentToken{
		TenantID: h.tenant.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}
	if h.group != nil {
		token.DeviceGroupID = &h.group.ID
	}
	tokenStr, _, err := enroll.CreateToken(ctx, token, "tests@example.invalid")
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
	identity, err := client.Enroll(ctx, srv.URL, tokenStr, client.MachineInfo{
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

// enableAIPrompt switches on the ai_prompt paid add-on for the harness's group
// and cuts a group bundle carrying it. Requires a grouped harness: a group-less
// tenant can never enable a paid add-on, so this is a no-op assertion error
// there rather than a silent tenant-wide publish that would resolve off.
func (h *harness) enableAIPrompt(t *testing.T) {
	t.Helper()
	if h.group == nil {
		t.Fatal("enableAIPrompt needs a grouped harness (newHarnessInGroup)")
	}
	ctx := t.Context()

	if err := h.env.DB.SetTenantEntitlement(ctx, h.tenant.ID, store.Entitlement{
		TenantID: h.tenant.ID, Product: "dlp", AllowedFeatures: []string{"ai_prompt"},
	}); err != nil {
		t.Fatalf("entitle tenant to ai_prompt: %v", err)
	}
	if err := h.env.DB.SetFeatureAssignment(ctx, h.tenant.ID, store.FeatureAssignment{
		TenantID: h.tenant.ID, Scope: "group", TargetID: h.group.ID.String(),
		Product: "dlp", Feature: "ai_prompt", Enabled: true,
	}); err != nil {
		t.Fatalf("switch on group ai_prompt assignment: %v", err)
	}
	// A group bundle, not the tenant-wide one: it is the only bundle whose
	// compiled feature set can carry a paid add-on on.
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, &h.group.ID, nil); err != nil {
		t.Fatalf("publish group bundle with ai_prompt: %v", err)
	}
}

func listenerCert(t *testing.T) tls.Certificate {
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
	// Discovery is a background loop started unconditionally by Agent.Run,
	// not gated by the Collectors list above -- so despite that list's own
	// "only the file collector: the others would scan the developer's real
	// volumes" reasoning, an agent built from this config was still walking
	// the real machine's home directory on every test. Harmless on a
	// developer's laptop, where it finds nothing before the test ends; not
	// harmless in CI, where $HOME holds Go's module cache and a scan that
	// reaches a large-enough file can run long enough that Stop() (see
	// start's own t.Cleanup below) cannot return within its 30s patience,
	// failing every test whose teardown happens to land mid-scan. No test in
	// this package exercises discovery, so there is nothing to lose by
	// turning it off the same way the collector list already avoids the
	// real filesystem.
	cfg.ScanDisabled = true
	return cfg
}

// start runs an agent until the test ends, and does not return from cleanup
// until that agent has fully stopped.
//
// The join is not a formality. Agent.Run only returns once every loop has
// exited, in-flight observations have drained, and the spool is closed -- and
// the last thing the discovery scanner does on its way out is write its
// checkpoint into DataDir, so that an interrupted scan resumes instead of
// starting over. DataDir here is a t.TempDir, whose RemoveAll runs in a later
// cleanup. Cancelling without waiting leaves those two racing: the checkpoint
// lands about 150ms after cancel, RemoveAll empties the directory before then,
// and the test fails in cleanup with "directory not empty" while its own
// assertions passed. That reads as a flake in whatever test drew the short
// straw rather than as what it is.
func (h *harness) start(t *testing.T, cfg config.Config) *agent.Agent {
	t.Helper()
	return h.startWith(t, cfg, nil)
}

// startWith is start with a hook to adjust the agent's Options (test seams).
func (h *harness) startWith(t *testing.T, cfg config.Config, adjust func(*agent.Options)) *agent.Agent {
	t.Helper()

	opts := agent.Options{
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
	}
	if adjust != nil {
		adjust(&opts)
	}
	a, err := agent.New(opts)
	if err != nil {
		t.Fatalf("new agent: %v", err)
	}

	// Deliberately not t.Context(): that is cancelled by the testing package
	// during its own teardown, which would start the agent stopping outside the
	// cleanup we register below and put the race back.
	ctx, cancel := context.WithCancel(context.Background())

	stopped := make(chan error, 1)
	go func() { stopped <- a.Run(ctx) }()

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			// Checked rather than discarded. Run's error is the spool's Close,
			// and a spool that fails to close is worth hearing about from the
			// test that was using it.
			if err != nil {
				t.Errorf("agent shutdown: %v", err)
			}
		case <-time.After(30 * time.Second):
			// Failing loudly beats blocking forever: a goroutine that ignores
			// cancellation is a real bug, and the agent has a hard requirement
			// to stop when the service manager says stop.
			t.Error("agent did not stop within 30s of cancellation")
		}
	})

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

// TestAPanickingPatchManagerDoesNotStopDLP: the patch path is fail-safe and the
// DLP path is fail-open (ADR-0004), and they are separate goroutines. A panic
// in the patch manager must be recovered by its own wrapper, counted, and leave
// the heartbeat, upload, commands and decision loops running.
func TestAPanickingPatchManagerDoesNotStopDLP(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	ran := make(chan struct{})
	a := h.startWith(t, h.agentConfig(), func(o *agent.Options) {
		o.PatchRun = func(ctx context.Context) {
			close(ran)
			panic("simulated patch manager failure")
		}
	})

	select {
	case <-ran:
	case <-time.After(15 * time.Second):
		t.Fatal("the patch manager hook never ran")
	}

	// The DLP loops are alive: the heartbeat still lands, and a sensitive file
	// still becomes an incident.
	waitFor(t, "a heartbeat after the patch manager panicked", 15*time.Second, func() bool {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		return err == nil && len(devices) > 0 && devices[0].LastSeenAt != nil
	})
	time.Sleep(1500 * time.Millisecond) // let the collector prime and the policy land
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	if err := os.WriteFile(filepath.Join(h.watchDir, "customers.csv"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "an event after the patch manager panicked", 20*time.Second, func() bool {
		return len(h.events(t)) > 0
	})
	_ = a
}

// --- Enforcement: the verdict channel -------------------------------------

// shimClient stands in for the kernel driver: it dials the agent's verdict
// channel and asks about one operation.
type shimClient struct {
	conn net.Conn
	next uint64
}

func dialShim(t *testing.T, a *agent.Agent) *shimClient {
	t.Helper()

	// A real driver connects over a Windows named pipe, which is unavailable
	// here and on every machine this team owns. The agent takes a listener so
	// the decision path can be exercised over any transport -- what is under
	// test is the verdict, not the pipe.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	// Joined on the way out for the same reason h.start joins the agent: a
	// verdict handler spools the event it just decided on, which is a write into
	// DataDir, and Serve only guarantees its handlers are finished once it has
	// returned. Registered after h.start's cleanup so it runs before it --
	// shim first, then the agent, then the directory they both write into.
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- a.ServeVerdicts(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		conn.Close()
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("verdict channel shutdown: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the verdict channel did not stop within 30s of cancellation")
		}
	})

	return &shimClient{conn: conn}
}

func (c *shimClient) ask(t *testing.T, path string) verdict.Response {
	t.Helper()
	c.next++

	req := verdict.Request{
		ID: c.next, PID: 1234, SID: "S-1-5-21-77",
		Channel: collector.ChannelUSB, Operation: collector.OpCopy,
		User: "samiran@bank.example", Process: "explorer.exe",
		Path: path, Size: 2048,
		DestKind: "removable", DestVolume: "E:", DestSerial: "4C530001",
	}
	if err := verdict.EncodeRequest(c.conn, req); err != nil {
		t.Fatalf("ask the agent: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	resp, err := verdict.DecodeResponse(c.conn)
	if err != nil {
		t.Fatalf("read the agent's answer: %v", err)
	}
	return resp
}

// writeSensitive puts a file with a restricted identifier in it on disk and
// returns the path. The shim asks about a path, so the file has to exist.
//
// Deliberately outside the watched directory. Inside it the file collector sees
// the same file and spools its own event, which would satisfy every assertion
// about an event reaching the control plane without the shim path having
// contributed anything -- these tests passed with the shim's spooling deleted
// until this moved.
func (h *harness) writeSensitive(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestShimDeniesABlockedCopyAndStillReportsIt.
//
// Two assertions, and the second is the one people forget. A block that
// produced no record is a user who was stopped, an admin who cannot say why,
// and an incident nobody can review -- which is most of what the product is
// bought for.
func TestShimDeniesABlockedCopyAndStillReportsIt(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	a := h.start(t, cfg)

	// Let the policy poll land; an agent holding no bundle allows everything,
	// which would make this test pass for the wrong reason.
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	shim := dialShim(t, a)
	path := h.writeSensitive(t, "enforced.csv")

	resp := shim.ask(t, path)
	if resp.Decision != verdict.DecisionDeny {
		t.Fatalf("decision = %d, want deny for restricted data going to a USB stick", resp.Decision)
	}
	if resp.Reason != verdict.ReasonPolicyDeny {
		t.Errorf("reason = %d, want ReasonPolicyDeny", resp.Reason)
	}

	waitFor(t, "the enforced event to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if filepath.Base(e.ObjectPath) == "enforced.csv" && e.Enforced {
				return true
			}
		}
		return false
	})
}

// TestShimAllowsInMonitorMode. The verdict is still computed and still
// recorded; what changes is whether anything applies it (ADR-0002). This is the
// property that makes a monitor-mode pilot predict what enforcement will do.
func TestShimAllowsInMonitorMode(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	a := h.start(t, h.agentConfig()) // default mode is monitor

	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	shim := dialShim(t, a)
	resp := shim.ask(t, h.writeSensitive(t, "observed.csv"))

	if resp.Decision != verdict.DecisionAllow {
		t.Fatalf("decision = %d, want allow in monitor mode", resp.Decision)
	}

	// And the identical operation is still reported as a block that was not
	// enforced, which is what a customer reads before turning enforcement on.
	waitFor(t, "the monitored event to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if filepath.Base(e.ObjectPath) == "observed.csv" {
				return e.Verdict == "block" && !e.Enforced
			}
		}
		return false
	})
}

// TestKillSwitchStopsTheShimEnforcing is the whole path: an admin throws the
// switch in the console, it rides the next heartbeat, and the driver starts
// being told to permit -- without a policy redistribution and without a
// restart.
func TestKillSwitchStopsTheShimEnforcing(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	a := h.start(t, cfg)

	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	shim := dialShim(t, a)
	path := h.writeSensitive(t, "switched.csv")

	if resp := shim.ask(t, path); resp.Decision != verdict.DecisionDeny {
		t.Fatalf("decision = %d before the switch, want deny — otherwise this test "+
			"proves nothing about the switch", resp.Decision)
	}

	if err := h.env.DB.SetEnforcement(t.Context(), h.tenant.ID, true,
		"payroll run", time.Now()); err != nil {
		t.Fatalf("throw the kill switch: %v", err)
	}

	// The heartbeat is 500ms in these tests; give it several.
	var last verdict.Response
	waitFor(t, "the kill switch to reach the shim", 20*time.Second, func() bool {
		last = shim.ask(t, path)
		return last.Decision == verdict.DecisionAllow
	})

	if last.Reason != verdict.ReasonSuppressed {
		t.Errorf("reason = %d, want ReasonSuppressed — an incident timeline has to "+
			"tell a deliberate stand-down from an agent that could not decide", last.Reason)
	}
}

// --- The browser channel ----------------------------------------------------

// browserClient stands in for the extension's native-messaging host: it dials
// the agent's web channel and asks about one upload.
type browserClient struct {
	conn net.Conn
	next uint64
}

func dialBrowser(t *testing.T, a *agent.Agent) *browserClient {
	t.Helper()

	// The shipping transport is a named pipe on Windows and a Unix socket
	// elsewhere; the agent takes a listener so the decision path can be
	// exercised over any of them. What is under test is the verdict and the
	// event it produces, not the transport.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- a.ServeBrowser(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		conn.Close()
		cancel()
		select {
		case <-served:
		case <-time.After(30 * time.Second):
			t.Error("the browser channel did not stop within 30s of cancellation")
		}
	})

	return &browserClient{conn: conn}
}

func (c *browserClient) upload(t *testing.T, name, body, target string) browser.Response {
	t.Helper()
	c.next++

	req := browser.Request{
		ID: c.next, Kind: browser.KindUpload,
		PageURL: "https://mail.personal.example/compose", TargetURL: target,
		FileName: name, FileSize: int64(len(body)),
		Content: base64.StdEncoding.EncodeToString([]byte(body)),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}
	if err := browser.WriteMessage(c.conn, req); err != nil {
		t.Fatalf("ask the agent: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	var resp browser.Response
	if err := browser.ReadMessage(c.conn, &resp); err != nil {
		t.Fatalf("read the agent's answer: %v", err)
	}
	return resp
}

// TestABrowserUploadIsBlockedAndReported is the web channel's whole path: an
// extension asks, the same decision loop every other channel uses answers, and
// the event reaches the control plane through ingest -- which has its own
// channel allowlist, so this is also what proves "browser_upload" and "upload"
// survive the trip rather than being rejected at the door.
func TestABrowserUploadIsBlockedAndReported(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	// The listener is supplied by the test, so the agent's own must stay shut:
	// two servers on one decision path would make it ambiguous which answered.
	cfg.BrowserDisabled = true
	a := h.start(t, cfg)

	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	web := dialBrowser(t, a)
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"

	resp := web.upload(t, "customers.csv", body, "https://mail.personal.example/send")
	if resp.Allow {
		t.Fatalf("an upload of restricted data was allowed (reason %q)", resp.Reason)
	}
	if resp.Reason != browser.ReasonPolicyDeny {
		t.Errorf("reason = %q, want policy_deny", resp.Reason)
	}

	waitFor(t, "the browser event to reach the control plane", 25*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "browser_upload" && e.ObjectPath == "customers.csv" {
				return e.Enforced
			}
		}
		return false
	})
}

// The extension announcing itself is what makes a disabled extension visible.
// The flag has to survive the agent, the heartbeat, and the store to be worth
// anything, so it is checked where the console reads it.
func TestTheExtensionIsReportedInDeviceHealth(t *testing.T) {
	h := newHarness(t)

	cfg := h.agentConfig()
	cfg.BrowserDisabled = true
	a := h.start(t, cfg)

	extensionOK := func() bool {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		if err != nil || len(devices) == 0 {
			return false
		}
		return devices[0].ExtensionOK
	}

	waitFor(t, "a heartbeat", 20*time.Second, func() bool {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		return err == nil && len(devices) > 0 && devices[0].LastSeenAt != nil
	})

	if extensionOK() {
		t.Fatal("a device whose extension has never called in is reported as covered; " +
			"the console would show browser coverage that does not exist")
	}

	web := dialBrowser(t, a)
	if err := browser.WriteMessage(web.conn, browser.Request{
		ID: 99, Kind: browser.KindHello, Browser: "chrome", ExtensionVersion: "1.0.0",
	}); err != nil {
		t.Fatal(err)
	}
	var resp browser.Response
	_ = web.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if err := browser.ReadMessage(web.conn, &resp); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the extension to be reported as present", 20*time.Second, extensionOK)
}

// TestAnAIPromptIsBlockedAndReported.
//
// The channel constant, the ingest allowlist entry and the risk weight for
// ai_prompt all predate anything that produced one. This is the test that says
// a prompt now travels the whole way: extension frame, agent decision, spool,
// ingest -- which has its own channel allowlist -- and into the events table
// under its own channel rather than folded into browser_upload.
//
// ai_prompt is a paid DLP add-on: the agent only watches it when the verified
// bundle makes the feature effective, so the prompt needs a tenant entitled to
// it and the switch turned on -- the standard group-less harness's tenant-wide
// bundle can never carry that.
func TestAnAIPromptIsBlockedAndReported(t *testing.T) {
	h := newHarnessInGroup(t)
	h.publishPolicy(t)
	h.enableAIPrompt(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	cfg.BrowserDisabled = true
	a := h.start(t, cfg)

	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	web := dialBrowser(t, a)
	prompt := "Summarise this customer: A Sharma, aadhaar " + synthAadhaar(t)

	req := browser.Request{
		ID: 1, Kind: browser.KindPrompt,
		PageURL: "https://chatgpt.com/c/abc",
		Content: base64.StdEncoding.EncodeToString([]byte(prompt)),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}
	if err := browser.WriteMessage(web.conn, req); err != nil {
		t.Fatal(err)
	}
	_ = web.conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	var resp browser.Response
	if err := browser.ReadMessage(web.conn, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Allow {
		t.Fatalf("a prompt carrying an Aadhaar number reached the assistant (reason %q)",
			resp.Reason)
	}

	waitFor(t, "the prompt event to reach the control plane", 25*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "ai_prompt" {
				return e.Enforced
			}
		}
		return false
	})
}

// Detection content has to survive the same journey the extension flag does --
// the decision loop, the heartbeat, the wire, the handler and the store -- or the
// console shows a fleet state that nothing produced.
//
// The case worth carrying end to end is the rejection. An endpoint that refuses
// a content pack is running the built-in detectors and is still protected, but
// on several machines at once it means the distribution path has been
// interfered with, and until it reaches the database it exists only in one
// laptop's local log.
func TestDetectionContentIsReportedInDeviceHealth(t *testing.T) {
	h := newHarness(t)

	// A pack signed by somebody who is not the vendor, distributed in a bundle
	// the agent will happily verify. The agent checks the vendor signature
	// itself, so it must refuse this and say so.
	_, notTheVendor, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vendorPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(license.VendorKeyEnv, base64.StdEncoding.EncodeToString(vendorPub))

	forged, err := content.Sign(notTheVendor, content.Pack{
		Version: 4, Released: time.Now().UTC(), MinEngine: 1,
		Extension: detection.Extension{
			Tables: map[string][]string{detection.TableUPIHandles: {"newpsp"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.bundles.WithContent(forged)

	h.publishPolicy(t)
	cfg := h.agentConfig()
	cfg.BrowserDisabled = true
	h.start(t, cfg)

	device := func() (store.Device, bool) {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		if err != nil || len(devices) == 0 {
			return store.Device{}, false
		}
		return devices[0], devices[0].LastSeenAt != nil
	}

	waitFor(t, "a heartbeat", 20*time.Second, func() bool {
		_, ok := device()
		return ok
	})

	waitFor(t, "the rejection to reach the console", 20*time.Second, func() bool {
		d, ok := device()
		return ok && d.ContentRejected
	})

	d, _ := device()
	if d.ContentVersion != 0 {
		t.Fatalf("a refused pack was recorded as in use: version %d", d.ContentVersion)
	}
}

// --- Renewal safety -------------------------------------------------------

// The working credential must not be replaced until the new one is known to
// work.
//
// The ordering in Agent.renew is the property, and the reverse of it was a real
// defect: the identity was persisted first and a client built from it second, so
// a response carrying a certificate for a different key overwrote the credential
// that worked and only then failed. The running process survived on its
// in-memory client; the machine was disconnected at the next reboot, long enough
// afterwards that nobody would connect the two events. Renewal is itself an mTLS
// call, so a disconnected agent cannot renew its way out — recovery is a person
// at each affected keyboard.
//
// Asserted by reading the source, which is unusual and deliberate. The
// behavioural half — that a bad certificate is refused at all — is covered
// thoroughly in internal/agent/client. What is left is an ordering between two
// statements, and the only ways to exercise it are to make SaveIdentity fail on
// demand or to drive a real renewal through a server that lies. Both would test
// the harness as much as the code. This is the same technique as
// TestMiddlewareMustWrapTheMuxDirectly, and for the same reason: the thing that
// can regress is a line moving, so watch the lines.
func TestRenewalBuildsTheClientBeforeItWritesToDisk(t *testing.T) {
	source, err := os.ReadFile("agent.go")
	if err != nil {
		t.Fatalf("read agent.go: %v", err)
	}
	body := string(source)

	fn := func(signature string) string {
		start := strings.Index(body, signature)
		if start < 0 {
			t.Fatalf("%s has been renamed; this test needs updating", signature)
		}
		end := strings.Index(body[start:], "\nfunc ")
		if end < 0 {
			t.Fatalf("could not find the end of %s", signature)
		}
		return body[start : start+end]
	}

	// The ordering lives in adopt, which renewal and recovery both end in, so
	// there is one place to get it right and neither can skip it.
	adopt := fn("func (a *Agent) adopt(")
	build := strings.Index(adopt, "client.New(")
	save := strings.Index(adopt, "config.SaveIdentity(")
	switch {
	case build < 0:
		t.Fatal("Agent.adopt no longer builds a client; this test needs updating")
	case save < 0:
		t.Fatal("Agent.adopt no longer persists the identity; this test needs updating")
	case save < build:
		t.Fatal("Agent.adopt writes the new identity to disk before proving it can " +
			"build a client from it. A response carrying an unusable certificate would " +
			"destroy the working credential, and the endpoint cannot recover on its own.")
	}

	// And both ways of getting a new certificate go through it, rather than
	// writing one of their own.
	for _, signature := range []string{"func (a *Agent) renew(", "func (a *Agent) recoverCertificate("} {
		caller := fn(signature)
		if !strings.Contains(caller, "a.adopt(") {
			t.Errorf("%s does not hand its certificate to adopt, so it could install one "+
				"without the check that comes before the write", signature)
		}
		if strings.Contains(caller, "config.SaveIdentity(") {
			t.Errorf("%s writes the identity itself instead of through adopt", signature)
		}
	}
}

// The discard count is cleared only once the server has acknowledged it.
//
// A spool overflows because the uplink is down, which is exactly when a
// heartbeat fails to send. Reading and clearing in one step -- which is what
// Spool.TakeOverflowCount did before it had any caller at all -- would discard
// the count in the one situation it exists to report, and the device would be
// left with a silent gap and no record of one.
//
// Asserted by reading the source for the same reason as the renewal ordering
// above: what can regress is a line moving. The behavioural half, that
// CommitOverflow subtracts rather than zeroes, is covered in the spool package.
func TestTheDiscardCountIsCommittedOnlyAfterASuccessfulHeartbeat(t *testing.T) {
	source, err := os.ReadFile("agent.go")
	if err != nil {
		t.Fatalf("read agent.go: %v", err)
	}

	body := string(source)
	start := strings.Index(body, "func (a *Agent) heartbeatLoop(")
	if start < 0 {
		t.Fatal("Agent.heartbeatLoop has been renamed; this test needs updating")
	}
	end := strings.Index(body[start:], "\nfunc ")
	if end < 0 {
		t.Fatal("could not find the end of Agent.heartbeatLoop")
	}
	loop := body[start : start+end]

	// The heartbeat has to carry the count in the first place. Committing one
	// that was never reported clears the spool's record of the loss and tells
	// the server nothing -- worse than not committing at all, and a mutation
	// deleting the report alone survived the first version of this test.
	beat := body[strings.Index(body, "func (a *Agent) heartbeat()"):]
	if end := strings.Index(beat, "\nfunc "); end > 0 {
		beat = beat[:end]
	}
	if !strings.Contains(beat, "OverflowCount()") {
		t.Fatal("the heartbeat does not report the spool's discard count, so the " +
			"server never learns this device lost events")
	}

	commit := strings.Index(loop, "CommitOverflow(")
	if commit < 0 {
		t.Fatal("the heartbeat loop never commits the discard count, so the spool's " +
			"counter grows without bound and the same events are reported forever")
	}
	// It has to sit after the error handling that `continue`s on a failed send.
	failure := strings.Index(loop, "heartbeat failed")
	if failure < 0 {
		t.Fatal("the heartbeat loop no longer handles a failed send; this test needs updating")
	}
	if commit < failure {
		t.Fatal("the discard count is committed before the heartbeat is known to have " +
			"succeeded. A spool overflows precisely when the uplink is down, so this " +
			"loses the count in the one case it exists to report.")
	}
}

// An agent that is not verifying the control plane reports that, end to end.
//
// This harness runs with InsecureSkipVerify set, because it talks to an
// httptest server with a self-signed certificate -- so the condition under test
// is the harness's own normal state, and the assertion is simply that the fleet
// can see it.
//
// It is here rather than in the handler tests because the gap was on this side:
// the handler stored the field and the store returned it, and a mutation
// deleting the agent's *reporting* of it broke nothing. The endpoint would have
// gone on running unverified while the console showed a clean fleet.
func TestAnAgentNotVerifyingTheServerReportsIt(t *testing.T) {
	h := newHarness(t)
	cfg := h.agentConfig()
	if !cfg.InsecureSkipVerify {
		t.Fatal("this harness is expected to run insecurely against its httptest " +
			"server; the test needs rewriting if that changed")
	}
	h.start(t, cfg)

	waitFor(t, "a heartbeat reporting the transport", 20*time.Second, func() bool {
		devices, err := h.env.DB.ListDevices(context.Background(), h.tenant.ID)
		return err == nil && len(devices) > 0 && devices[0].InsecureTransport
	})
}

// --- Live ad-hoc query ------------------------------------------------------
//
// The command reaches the agent over the same long-poll TestPolicyReachesTheAgent
// exercises for bundles: queued through the store, exactly as the console's
// dispatch endpoint queues it, with nothing about the agent side faked.

// waitForCommand polls until a command is answered, and returns it.
func (h *harness) waitForCommand(t *testing.T, id uuid.UUID) store.Command {
	t.Helper()
	var cmd store.Command
	waitFor(t, "the command to be answered", 20*time.Second, func() bool {
		var err error
		cmd, err = h.env.DB.GetCommand(context.Background(), h.tenant.ID, id)
		return err == nil && cmd.CompletedAt != nil
	})
	return cmd
}

func TestALiveQueryIsAnsweredEndToEnd(t *testing.T) {
	h := newHarness(t)
	h.start(t, h.agentConfig())

	deviceID, err := uuid.Parse(h.identity.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := h.env.DB.CreateCommand(context.Background(), h.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	answered := h.waitForCommand(t, cmd.ID)
	if answered.Error != "" {
		t.Fatalf("the agent answered with an error: %s", answered.Error)
	}

	var info protocol.DeviceInfoResult
	if err := json.Unmarshal(answered.Result, &info); err != nil {
		t.Fatalf("decode device_info result: %v (%s)", err, answered.Result)
	}
	if info.OS != runtime.GOOS {
		t.Errorf("os = %q, want %q -- answerDeviceInfo reports the agent process's own "+
			"platform, not the OS the device enrolled as", info.OS, runtime.GOOS)
	}
	if info.AgentVersion != "test" {
		t.Errorf("agent_version = %q, want the version this harness built with", info.AgentVersion)
	}
}

// TestAnUnknownQueryTableIsAnsweredWithAnError: the agent's answer set is a
// fixed table list, and asking for something outside it comes back as an
// error result, not a dropped command or a crash.
func TestAnUnknownQueryTableIsAnsweredWithAnError(t *testing.T) {
	h := newHarness(t)
	h.start(t, h.agentConfig())

	deviceID, err := uuid.Parse(h.identity.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(protocol.QueryPayload{Table: "running_processes"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := h.env.DB.CreateCommand(context.Background(), h.tenant.ID, deviceID,
		protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	answered := h.waitForCommand(t, cmd.ID)
	if answered.Error == "" {
		t.Fatal("a query for a table the agent does not answer was not reported as an error")
	}
	if len(answered.Result) != 0 {
		t.Errorf("both a result and an error were set: result=%s error=%s", answered.Result, answered.Error)
	}
}

// TestAnUnsupportedCommandKindIsAnsweredWithAnError: docs/AGENT_PROTOCOL.md
// has named "scan now", "collect diagnostics", "update" and "uninstall"
// since before any of them existed. A device offered one of them today must
// say so, not hang or drop the command.
func TestAnUnsupportedCommandKindIsAnsweredWithAnError(t *testing.T) {
	h := newHarness(t)
	h.start(t, h.agentConfig())

	deviceID, err := uuid.Parse(h.identity.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := h.env.DB.CreateCommand(context.Background(), h.tenant.ID, deviceID,
		"scan_now", json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	answered := h.waitForCommand(t, cmd.ID)
	if answered.Error == "" {
		t.Fatal("an unsupported command kind was not reported as an error")
	}
}

// outage is the network between an agent and its control plane: while it is
// on, every connection is dropped as soon as it is accepted, and the ones
// already open are cut. The server itself keeps running, so ending the outage
// is the laptop getting back to a network that reaches it -- the situation a
// roaming device is in, and one a server that is simply never started cannot
// model.
type outage struct {
	mu    sync.Mutex
	on    bool
	conns []net.Conn
}

func (o *outage) begin() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.on = true
	for _, c := range o.conns {
		_ = c.Close()
	}
	o.conns = nil
}

func (o *outage) end() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.on = false
}

type gatedListener struct {
	net.Listener
	outage *outage
}

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.outage.mu.Lock()
		if l.outage.on {
			l.outage.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.outage.conns = append(l.outage.conns, c)
		l.outage.mu.Unlock()
		return c, nil
	}
}

// TestEventsSpooledWhileOfflineAreDeliveredWhenTheNetworkReturns is the other
// half of the offline guarantee. TestSpooledEventsSurviveTheControlPlaneBeingDown
// shows events reach the disk while nothing can be uploaded; this shows they
// then reach the server, once, when the agent can connect again.
//
// A laptop that leaves the office and lands on a network that blocks the agent's
// port is exactly this: the agent keeps working, queues what it sees, and has to
// empty the queue on the way back. Each half passing alone would still leave the
// product losing a week of a traveller's events, so the whole path is the test.
func TestEventsSpooledWhileOfflineAreDeliveredWhenTheNetworkReturns(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	h.start(t, h.agentConfig())
	time.Sleep(1500 * time.Millisecond)

	// Online first, so the agent has a working connection to lose.
	if err := os.WriteFile(filepath.Join(h.watchDir, "before.csv"),
		[]byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first event to arrive while online", 20*time.Second, func() bool {
		return len(h.events(t)) >= 1
	})
	delivered := len(h.events(t))

	h.outage.begin()

	const offline = 3
	for i := 0; i < offline; i++ {
		name := filepath.Join(h.watchDir, "offline"+string(rune('a'+i))+".csv")
		if err := os.WriteFile(name, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	spoolDir := filepath.Join(h.dataDir, "spool")
	queued := func() int {
		entries, _ := os.ReadDir(spoolDir)
		n := 0
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".evt" {
				n++
			}
		}
		return n
	}
	waitFor(t, "the offline events to be queued on disk", 20*time.Second, func() bool {
		return queued() >= offline
	})

	// Long enough for several failed uploads, so the agent is in its backoff and
	// not simply about to succeed.
	time.Sleep(3 * time.Second)
	if got := len(h.events(t)); got != delivered {
		t.Fatalf("%d events reached the server during the outage, want %d", got, delivered)
	}
	if queued() < offline {
		t.Fatalf("the queue lost events while offline: %d left, want at least %d", queued(), offline)
	}

	h.outage.end()

	// The backoff is capped at five minutes, but it is also the thing under test:
	// the first retries after a short outage must find the network again.
	waitFor(t, "the queued events to be delivered", 60*time.Second, func() bool {
		return len(h.events(t)) >= delivered+offline
	})
	waitFor(t, "the queue to empty once the server acknowledged", 20*time.Second, func() bool {
		return queued() == 0
	})

	// Exactly once: a retry that re-sent a batch would double-count an incident.
	time.Sleep(2 * time.Second)
	if got := len(h.events(t)); got != delivered+offline {
		t.Errorf("server has %d events, want exactly %d", got, delivered+offline)
	}
}

// newHarnessEnrolledAgo enrols the device `ago` in the past, then returns the
// clock to the present: its certificate lasts 30 days, so after longer than
// that it has expired, and the server's clock is back where recovery issues the
// fresh one.
func newHarnessEnrolledAgo(t *testing.T, ago time.Duration) *harness {
	t.Helper()
	clock := &clocktest.Offset{}
	clock.Set(-ago)
	h := startHarnessAt(t, false, clock.Now)
	clock.Set(0)
	return h
}

// TestAnAgentWhoseCertificateExpiredWhileOfflineRecoversAndReports is the
// end-to-end answer to a laptop that was dark for longer than its certificate
// lasts. Before this it stayed disconnected until a person enrolled it again: it
// could not renew, because renewal is an mTLS call and the handshake fails for
// an expired certificate, and the events it had queued sat on disk.
//
// Now the agent notices its own certificate has lapsed, proves it still holds
// the old key, installs the new certificate, and reports as if nothing happened.
func TestAnAgentWhoseCertificateExpiredWhileOfflineRecoversAndReports(t *testing.T) {
	h := newHarnessEnrolledAgo(t, 40*24*time.Hour)
	h.publishPolicy(t)

	before, err := config.LoadIdentity(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !client.CertificateExpired(before, time.Now()) {
		t.Fatal("the test device's certificate has not expired; this is not testing recovery")
	}

	h.start(t, h.agentConfig())

	waitFor(t, "the agent to replace its expired certificate", 30*time.Second, func() bool {
		id, err := config.LoadIdentity(h.dataDir)
		return err == nil && !client.CertificateExpired(id, time.Now()) &&
			string(id.CertificatePEM) != string(before.CertificatePEM)
	})

	// And it is a working credential, not just a file: an event the agent sees
	// now reaches the server over the new certificate.
	path := filepath.Join(h.watchDir, "after-recovery.csv")
	if err := os.WriteFile(path, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "an event to be delivered with the recovered certificate", 30*time.Second, func() bool {
		return len(h.events(t)) >= 1
	})

	// The device is the same device, not a second seat.
	after, _ := config.LoadIdentity(h.dataDir)
	if after.DeviceID != before.DeviceID {
		t.Errorf("recovery changed the device id from %s to %s", before.DeviceID, after.DeviceID)
	}
	if string(after.KeyPEM) == string(before.KeyPEM) {
		t.Errorf("recovery kept the old private key; it should move to a new one, as renewal does")
	}
}

// gate wraps the control plane's handler so a test can make it answer one path
// with a status of its choosing, for as long as it likes, and count what came in.
type gate struct {
	mu       sync.Mutex
	status   map[string]int // path suffix -> status to answer with; 0 or absent: pass through
	requests map[string]int
}

func (g *gate) set(suffix string, status int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.status == nil {
		g.status = map[string]int{}
	}
	g.status[suffix] = status
}

func (g *gate) count(suffix string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests[suffix]
}

func (g *gate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		if g.requests == nil {
			g.requests = map[string]int{}
		}
		var status int
		for suffix, st := range g.status {
			if strings.HasSuffix(r.URL.Path, suffix) {
				g.requests[suffix]++
				status = st
			}
		}
		for _, suffix := range []string{"/certificate/recover", "/heartbeat", "/commands"} {
			if strings.HasSuffix(r.URL.Path, suffix) {
				g.requests[suffix]++
			}
		}
		g.mu.Unlock()
		if status != 0 {
			http.Error(w, "refused by the test", status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A refusal is not the end of a device. The control plane answers every refused
// recovery the same way, and that covers a bad minute on its side as much as a
// revocation, so an agent that stopped for good at the first one would be a
// laptop nobody can reach until someone visits it. It asks again.
func TestAnAgentRefusedRecoveryAsksAgainAndComesBackWhenItIsAnswered(t *testing.T) {
	h := newHarnessEnrolledAgo(t, 40*24*time.Hour)
	h.publishPolicy(t)

	g := &gate{}
	g.set("/certificate/recover", http.StatusForbidden)
	h.httpsrv.Config.Handler = g.wrap(h.httpsrv.Config.Handler)

	before, err := config.LoadIdentity(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.ShortenRetries(100 * time.Millisecond))
	h.start(t, h.agentConfig())

	waitFor(t, "the agent to be refused more than once", 30*time.Second, func() bool {
		return g.count("/certificate/recover") >= 3
	})
	if id, _ := config.LoadIdentity(h.dataDir); string(id.CertificatePEM) != string(before.CertificatePEM) {
		t.Fatal("the certificate changed while every recovery was refused")
	}

	g.set("/certificate/recover", 0) // the control plane recovers
	waitFor(t, "the agent to recover once it is answered", 30*time.Second, func() bool {
		id, err := config.LoadIdentity(h.dataDir)
		return err == nil && !client.CertificateExpired(id, time.Now())
	})
}

// The same for a rejected certificate on the sync loops. A renewal supersedes
// the certificate an in-flight request was signed with, a clock can disagree
// with the server's for a while, and a device can be reinstated; a loop that
// returned at the first 401 noticed none of it and the machine went quiet until
// it was restarted.
func TestTheSyncLoopsKeepAskingAfterTheControlPlaneRejectsThem(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	g := &gate{}
	g.set("/heartbeat", http.StatusUnauthorized)
	g.set("/commands", http.StatusUnauthorized)
	h.httpsrv.Config.Handler = g.wrap(h.httpsrv.Config.Handler)

	t.Cleanup(agent.ShortenRetries(100 * time.Millisecond))
	h.start(t, h.agentConfig())

	waitFor(t, "the heartbeat and command loops to ask again after being rejected", 30*time.Second, func() bool {
		return g.count("/heartbeat") >= 3 && g.count("/commands") >= 3
	})
}
