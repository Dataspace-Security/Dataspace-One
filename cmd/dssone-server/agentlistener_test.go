package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnrolRateWindowComesFromTheEnvironment(t *testing.T) {
	t.Setenv("DLP_AGENT_ENROLL_RATE_WINDOW", "")
	if got := envDuration("DLP_AGENT_ENROLL_RATE_WINDOW"); got != 0 {
		t.Fatalf("unset: got %s, want 0 (the built-in window)", got)
	}
	t.Setenv("DLP_AGENT_ENROLL_RATE_WINDOW", "10m")
	if got := envDuration("DLP_AGENT_ENROLL_RATE_WINDOW"); got != 10*time.Minute {
		t.Fatalf("got %s, want 10m", got)
	}
	// A typo must stop startup rather than silently keep the default.
	t.Setenv("DLP_AGENT_ENROLL_RATE_WINDOW", "ten minutes")
	if got := envDuration("DLP_AGENT_ENROLL_RATE_WINDOW"); got >= 0 {
		t.Fatalf("malformed: got %s, want negative", got)
	}
}

// selfSigned makes a certificate for host and returns it and its key as PEM.
func selfSigned(t *testing.T, host string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func TestAgentCertificateComesFromPEMTextOrFiles(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, "oneagent.example")

	// Text, which is how Temps delivers it.
	if _, err := agentCertificate(config{agentCertPEM: certPEM, agentKeyPEM: keyPEM}); err != nil {
		t.Fatalf("PEM text: %v", err)
	}

	// Files.
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cp, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := agentCertificate(config{agentCert: cp, agentKey: kp}); err != nil {
		t.Fatalf("files: %v", err)
	}

	// Text wins over a file, so a stale file is never served by accident.
	otherCert, otherKey := selfSigned(t, "other.example")
	if err := os.WriteFile(cp, []byte(otherCert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(otherKey), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := agentCertificate(config{agentCert: cp, agentKey: kp, agentCertPEM: certPEM, agentKeyPEM: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if err := agentCertCovers(got, "https://oneagent.example:8443"); err != nil {
		t.Errorf("the file was served in place of the text: %v", err)
	}
}

func TestAgentCertificateRefusesWhatIsHalfSetOrMismatched(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, "oneagent.example")
	_, otherKey := selfSigned(t, "other.example")

	for name, cfg := range map[string]config{
		"nothing":            {},
		"only a file":        {agentCert: "/x/c.pem"},
		"only the PEM cert":  {agentCertPEM: certPEM},
		"only the PEM key":   {agentKeyPEM: keyPEM},
		"cert and wrong key": {agentCertPEM: certPEM, agentKeyPEM: otherKey},
		"junk":               {agentCertPEM: "x", agentKeyPEM: "y"},
	} {
		if _, err := agentCertificate(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The key must never appear in an error that ends up in a log.
	_, err := agentCertificate(config{agentCertPEM: certPEM, agentKeyPEM: otherKey})
	if err != nil && strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Error("the error repeats private key material")
	}
}

func TestTheCertificateMustCoverTheNameEndpointsAreTold(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, "oneagent.example")
	cert, err := agentCertificate(config{agentCertPEM: certPEM, agentKeyPEM: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if err := agentCertCovers(cert, "https://oneagent.example:8443"); err != nil {
		t.Errorf("matching name refused: %v", err)
	}
	if err := agentCertCovers(cert, "https://agents.other.example:8443"); err == nil {
		t.Error("a certificate for another name was accepted")
	}
	if err := agentCertCovers(cert, ""); err != nil {
		t.Errorf("no address set is not a mismatch: %v", err)
	}
}

func TestAgentURLMustBeAnHTTPSAddressSomeMachineCanUse(t *testing.T) {
	for _, ok := range []string{"", "https://oneagent.dataspacesecurity.com:8443", "https://a.example"} {
		if err := checkAgentURL(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"oneagent.example:8443", "http://a.example:8443", "https://a.example/agents",
		"https://<control-plane>:8443", "https://a.example:8443?x=1",
	} {
		if err := checkAgentURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMismatchedAgentSettingsAreSaidOutLoud(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	warnAgentSettings(config{role: "combined", agentAddr: ":8443"}, log)
	warnAgentSettings(config{role: "combined", agentURL: "https://a.example:8443"}, log)
	out := buf.String()
	if !strings.Contains(out, "-agent-url is not set") || !strings.Contains(out, "listener is off") {
		t.Errorf("settings that disagree were not reported:\n%s", out)
	}

	// Consistent, nothing set, and the split topology (an api-role console with
	// the URL its codes carry while the listener runs on an ingest host) are
	// all fine and must not nag.
	buf.Reset()
	warnAgentSettings(config{role: "combined", agentAddr: ":8443", agentURL: "https://a.example:8443"}, log)
	warnAgentSettings(config{role: "combined"}, log)
	warnAgentSettings(config{role: "api", agentURL: "https://a.example"}, log)
	if buf.Len() != 0 {
		t.Errorf("consistent settings produced a warning:\n%s", buf.String())
	}
}
