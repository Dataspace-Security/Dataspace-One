package agent

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// patchTrust builds what the patch engine verifies signed tickets against: the
// patch signing keys pinned at enrollment (NOT the policy bundle key), this
// device's own tenant and device ids, and the policy cache as the entitlement
// gate (it fails closed). It also reports how many usable keys were pinned so
// the caller can warn when there are none.
func patchTrust(id config.Identity, features patchengine.FeatureGate) (patchengine.Trust, int) {
	keys := pinnedPatchKeys(id)
	// The ring is the live key set: every copy of this Trust (the command
	// engine, the manager) sees a rotation through the shared pointer.
	return patchengine.Trust{
		Keys:     keys,
		Ring:     patchengine.NewKeyRing(keys),
		Features: features,
		TenantID: tenantFromCertPEM(id.CertificatePEM),
		DeviceID: id.DeviceID,
	}, len(keys)
}

// patchKeyStore applies signed key rotations, and the one-time key bootstrap
// of a device that enrolled with no patch key, for the agent. The live identity
// is read and written under the agent's client lock, the same lock renewal
// holds while it persists, so a renewal can never write back the pre-rotation
// keys.
type patchKeyStore struct {
	a    *Agent
	ring *patchengine.KeyRing
	now  func() time.Time
}

func newPatchKeyStore(a *Agent, ring *patchengine.KeyRing) *patchKeyStore {
	return &patchKeyStore{a: a, ring: ring, now: time.Now}
}

// Seq is the last applied rotation sequence.
func (s *patchKeyStore) Seq() int64 {
	s.a.clientMu.RLock()
	defer s.a.clientMu.RUnlock()
	return s.a.id.PatchKeySeq
}

// Rotate verifies and applies one document. The identity file is written
// FIRST; only then does the ring change. A crash in between leaves the old keys
// and old sequence on disk, and the same document applies cleanly on retry.
func (s *patchKeyStore) Rotate(doc protocol.SignedPatchKeyRotation) error {
	s.a.clientMu.Lock()
	defer s.a.clientMu.Unlock()

	cur := s.a.id
	next, seq, err := patchengine.ApplyRotation(pinnedPatchKeys(cur), cur.PatchKeySeq, doc, s.now())
	if err != nil {
		return err
	}
	updated := cur
	updated.PatchSigningKeys = make([][]byte, len(next))
	for i, k := range next {
		updated.PatchSigningKeys[i] = []byte(k)
	}
	updated.PatchKeySeq = seq
	if err := config.SaveIdentity(s.a.cfg.DataDir, updated); err != nil {
		return fmt.Errorf("persisting rotated patch keys: %w", err)
	}
	s.ring.Set(next)
	s.a.id = updated
	return nil
}

// NeedsBootstrap reports whether no patch key is pinned, so the sync asks the
// server for a bootstrap document.
func (s *patchKeyStore) NeedsBootstrap() bool {
	s.a.clientMu.RLock()
	defer s.a.clientMu.RUnlock()
	return len(pinnedPatchKeys(s.a.id)) == 0
}

// Bootstrap pins the patch keys of a bootstrap document signed by the bundle
// key this device pinned at enrollment. It is refused once any patch key is
// pinned (patchengine.ApplyBootstrap). Like Rotate, it runs under the client
// lock and writes the identity file before the ring changes.
func (s *patchKeyStore) Bootstrap(doc protocol.SignedPatchKeyBootstrap) error {
	s.a.clientMu.Lock()
	defer s.a.clientMu.Unlock()

	cur := s.a.id
	anchor := patchengine.BootstrapAnchor{
		TenantID: tenantFromCertPEM(cur.CertificatePEM),
		DeviceID: cur.DeviceID,
	}
	if len(cur.BundleSigningKey) == ed25519.PublicKeySize {
		anchor.BundleKey = ed25519.PublicKey(cur.BundleSigningKey)
	}
	next, seq, err := patchengine.ApplyBootstrap(pinnedPatchKeys(cur), cur.PatchKeySeq, anchor, doc, s.now())
	if err != nil {
		return err
	}
	updated := cur
	updated.PatchSigningKeys = make([][]byte, len(next))
	for i, k := range next {
		updated.PatchSigningKeys[i] = []byte(k)
	}
	updated.PatchKeySeq = seq
	if err := config.SaveIdentity(s.a.cfg.DataDir, updated); err != nil {
		return fmt.Errorf("persisting bootstrapped patch keys: %w", err)
	}
	s.ring.Set(next)
	s.a.id = updated
	return nil
}

// pinnedPatchKeys returns the well-formed patch keys of an identity.
func pinnedPatchKeys(id config.Identity) []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, len(id.PatchSigningKeys))
	for _, k := range id.PatchSigningKeys {
		if len(k) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(k))
		}
	}
	return keys
}

// tenantFromCertPEM reads the tenant id out of the device certificate's URI SAN
// (dataspace://<tenant>/device/<device>, set by the issuing CA). The identity
// does not store the tenant separately and the certificate is the credential the
// server itself authenticates, so it is the device's own source of truth.
// Returns "" when it cannot be read; a Trust with no tenant refuses every
// ticket (fail-safe).
func tenantFromCertPEM(certPEM []byte) string {
	for rest := certPEM; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return ""
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		for _, u := range cert.URIs {
			if u.Scheme == "dataspace" && strings.HasPrefix(u.Path, "/device/") && u.Host != "" {
				return u.Host
			}
		}
		return ""
	}
}
