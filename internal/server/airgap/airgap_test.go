package airgap

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func src(name, body string) Source {
	return Source{Name: name, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }}
}

func build(t *testing.T, priv ed25519.PrivateKey, m Manifest, srcs ...Source) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, m, srcs, func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func verifier(pub ed25519.PublicKey) func([]byte, []byte, string) error {
	return func(m, sig []byte, keyID string) error {
		if keyID != "k1" || !ed25519.Verify(pub, m, sig) {
			return errors.New("bad signature")
		}
		return nil
	}
}

func TestMonthlyBundleRoundTripsAndInstallsTheAgentRelease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	b := build(t, priv, Manifest{Kind: KindMonthly, BundleID: "b-1", IssuedAt: issued, ExpiresAt: issued.Add(MonthlyValidity),
		KeyID: "k1", AgentVersion: "2.4.0"},
		src(SectionVuln, `{"source":"x","records":[]}`), src(SectionKEV, `{"vulnerabilities":[]}`),
		src("agent/dssone-agent-linux-amd64", "ELF..."))
	o, err := Open(bytes.NewReader(b), issued.Add(24*time.Hour), verifier(pub))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if string(o.Sections[SectionKEV]) != `{"vulnerabilities":[]}` || o.Manifest.AgentVersion != "2.4.0" || len(o.Agent) != 1 {
		t.Fatalf("opened = %+v", o)
	}
	dist := t.TempDir()
	dir, err := o.InstallAgentRelease(dist)
	if err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	ver, _ := os.ReadFile(filepath.Join(dir, "VERSION"))
	if !strings.Contains(string(sums), "dssone-agent-linux-amd64") || strings.TrimSpace(string(ver)) != "2.4.0" {
		t.Fatalf("release dir: %s / %s", sums, ver)
	}
}

func TestBundlesAreRefusedWhenExpiredTamperedOrUntrusted(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	m := Manifest{Kind: KindKEVEmergency, BundleID: "kev-1", IssuedAt: issued, ExpiresAt: issued.Add(EmergencyValidity), KeyID: "k1"}
	b := build(t, priv, m, src(SectionKEV, `{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))

	if _, err := Open(bytes.NewReader(b), issued.Add(EmergencyValidity+time.Hour), verifier(pub)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Open(bytes.NewReader(b), issued, verifier(other)); err == nil {
		t.Fatal("untrusted key accepted")
	}
	// Swap the section's bytes (same length) after signing.
	tampered := bytes.Replace(b, []byte("CVE-2026-0001"), []byte("CVE-2026-9999"), 1)
	if _, err := Open(bytes.NewReader(tampered), issued, verifier(pub)); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered: %v", err)
	}
	// An extra file nobody signed.
	var buf bytes.Buffer
	tr := tar.NewReader(bytes.NewReader(b))
	tw := tar.NewWriter(&buf)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		tw.WriteHeader(h)
		tw.Write(body)
	}
	tw.WriteHeader(&tar.Header{Name: "sections/patch_catalogue.json", Size: 2, Mode: 0o644, Typeflag: tar.TypeReg})
	tw.Write([]byte("[]"))
	tw.Close()
	if _, err := Open(&buf, issued, verifier(pub)); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("extra file: %v", err)
	}
	// An emergency bundle cannot carry an agent update.
	var w bytes.Buffer
	m.AgentVersion = "1.0.0"
	err := Write(&w, m, []Source{src(SectionKEV, "{}"), src("agent/dssone-agent-linux-amd64", "x")},
		func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil })
	if err == nil {
		t.Fatal("an emergency bundle with an agent update was written")
	}
}

func TestFreshness(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour)
	recent := now.Add(-5 * 24 * time.Hour)
	past := now.Add(-time.Hour)
	if f := Assess(now, nil, nil); f.Stale {
		t.Fatal("nothing imported reported stale")
	}
	if f := Assess(now, &old, nil); !f.Stale {
		t.Fatal("a 40-day-old catalogue is not stale")
	}
	if f := Assess(now, &recent, &past); !f.Stale || !strings.Contains(f.Reason, "expired") {
		t.Fatalf("expired bundle: %+v", f)
	}
	if f := Assess(now, &recent, nil); f.Stale {
		t.Fatal("a recent catalogue reported stale")
	}
}
