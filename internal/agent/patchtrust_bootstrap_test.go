package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	bootTenant = "11111111-1111-1111-1111-111111111111"
	bootDevice = "22222222-2222-2222-2222-222222222222"
)

func bootDeviceCert(t *testing.T) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("dataspace://" + bootTenant + "/device/" + bootDevice)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func signBoot(t *testing.T, priv ed25519.PrivateKey, d protocol.PatchKeyBootstrap) protocol.SignedPatchKeyBootstrap {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedPatchKeyBootstrap{Doc: raw, Signature: ed25519.Sign(priv, protocol.PatchKeyBootstrapSignedBytes(raw))}
}

func TestPatchKeyStoreBootstrapPersistsAndThenRefuses(t *testing.T) {
	bundlePub, bundlePriv, _ := ed25519.GenerateKey(rand.Reader)
	patchPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	dir := t.TempDir()
	a := &Agent{
		cfg: config.Config{DataDir: dir},
		id: config.Identity{
			DeviceID: bootDevice, CertificatePEM: bootDeviceCert(t), KeyPEM: []byte("k"),
			BundleSigningKey: bundlePub,
		},
	}
	trust, pinned := patchTrust(a.id, nil)
	if pinned != 0 {
		t.Fatalf("pinned = %d", pinned)
	}
	ks := newPatchKeyStore(a, trust.Ring)
	ks.now = func() time.Time { return now }
	if !ks.NeedsBootstrap() {
		t.Fatal("a keyless store does not ask for a bootstrap")
	}

	doc := protocol.PatchKeyBootstrap{
		V: protocol.PatchKeyBootstrapVersion, Purpose: protocol.PatchKeyBootstrapPurpose,
		TenantID: bootTenant, DeviceID: bootDevice, Seq: 4, IssuedAt: now.Add(-time.Minute),
		Keys: [][]byte{patchPub},
	}
	// For another tenant: refused, nothing written.
	other := doc
	other.TenantID = "33333333-3333-3333-3333-333333333333"
	if err := ks.Bootstrap(signBoot(t, bundlePriv, other)); !errors.Is(err, patchengine.ErrBootstrapBinding) {
		t.Fatalf("other tenant: err = %v", err)
	}
	if _, err := config.LoadIdentity(dir); err == nil {
		t.Fatal("a refused bootstrap wrote the identity")
	}

	if err := ks.Bootstrap(signBoot(t, bundlePriv, doc)); err != nil {
		t.Fatal(err)
	}
	if ks.NeedsBootstrap() || ks.Seq() != 4 {
		t.Fatalf("after bootstrap: needs=%v seq=%d", ks.NeedsBootstrap(), ks.Seq())
	}
	if keys := trust.Ring.Snapshot(); len(keys) != 1 || !keys[0].Equal(patchPub) {
		t.Fatal("the live ring does not hold the bootstrapped key")
	}
	saved, err := config.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.PatchKeySeq != 4 || len(saved.PatchSigningKeys) != 1 || !ed25519.PublicKey(saved.PatchSigningKeys[0]).Equal(patchPub) {
		t.Fatalf("persisted identity: seq=%d keys=%d", saved.PatchKeySeq, len(saved.PatchSigningKeys))
	}

	// Once pinned, a bootstrap is refused even when it verifies.
	evilPub, _, _ := ed25519.GenerateKey(rand.Reader)
	doc.Keys = [][]byte{evilPub}
	if err := ks.Bootstrap(signBoot(t, bundlePriv, doc)); !errors.Is(err, patchengine.ErrBootstrapPinned) {
		t.Fatalf("second bootstrap: err = %v", err)
	}
	if keys := trust.Ring.Snapshot(); len(keys) != 1 || !keys[0].Equal(patchPub) {
		t.Fatal("a refused bootstrap changed the ring")
	}
}
