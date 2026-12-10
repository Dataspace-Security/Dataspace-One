package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Patch key bootstrap (see protocol.PatchKeyBootstrap).
//
// A device that enrolled while the patch control plane was off pins no patch
// key and so can never accept a rotation. The bootstrap hands it the current
// keys in a document signed by the policy-bundle key it pinned at enrollment,
// bound to its tenant and device id, freshly issued. It is accepted ONLY while
// no patch key is pinned: once one is, rotations are the only way the set
// changes, and a bootstrap is refused.

// Bootstrap failures. Each wraps ErrUnverifiedPatch.
var (
	ErrBootstrapPinned    = fmt.Errorf("%w: a patch key is already pinned; key bootstrap refused", ErrUnverifiedPatch)
	ErrBootstrapSignature = fmt.Errorf("%w: key bootstrap signature does not verify under the pinned bundle key", ErrUnverifiedPatch)
	ErrBootstrapMalformed = fmt.Errorf("%w: key bootstrap document is malformed", ErrUnverifiedPatch)
	ErrBootstrapBinding   = fmt.Errorf("%w: key bootstrap is for another tenant or device", ErrUnverifiedPatch)
	ErrBootstrapStale     = fmt.Errorf("%w: key bootstrap is outside its validity window", ErrUnverifiedPatch)
	ErrBootstrapKeys      = fmt.Errorf("%w: key bootstrap carries an invalid key set", ErrUnverifiedPatch)
)

// BootstrapAnchor is what a bootstrap document is checked against: the bundle
// key pinned at enrollment and this device's own tenant and device ids.
type BootstrapAnchor struct {
	BundleKey ed25519.PublicKey
	TenantID  string
	DeviceID  string
}

// ApplyBootstrap validates s for a device whose pinned patch keys are current
// and whose last applied rotation sequence is lastSeq, and returns the keys to
// pin and the sequence to adopt. It changes nothing; the caller persists the
// result and then swaps it in.
func ApplyBootstrap(current []ed25519.PublicKey, lastSeq int64, anchor BootstrapAnchor, s protocol.SignedPatchKeyBootstrap, now time.Time) ([]ed25519.PublicKey, int64, error) {
	for _, k := range current {
		if len(k) == ed25519.PublicKeySize {
			return nil, lastSeq, ErrBootstrapPinned
		}
	}
	if len(anchor.BundleKey) != ed25519.PublicKeySize || anchor.TenantID == "" || anchor.DeviceID == "" {
		// No anchor to verify against: fail safe.
		return nil, lastSeq, ErrBootstrapSignature
	}
	if len(s.Doc) == 0 || len(s.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(anchor.BundleKey, protocol.PatchKeyBootstrapSignedBytes(s.Doc), s.Signature) {
		return nil, lastSeq, ErrBootstrapSignature
	}

	var doc protocol.PatchKeyBootstrap
	dec := json.NewDecoder(bytes.NewReader(s.Doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, lastSeq, fmt.Errorf("%w: %v", ErrBootstrapMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, lastSeq, fmt.Errorf("%w: trailing data after document", ErrBootstrapMalformed)
	}
	if doc.V != protocol.PatchKeyBootstrapVersion {
		return nil, lastSeq, fmt.Errorf("%w: unsupported version %d", ErrBootstrapMalformed, doc.V)
	}
	if doc.Purpose != protocol.PatchKeyBootstrapPurpose {
		return nil, lastSeq, fmt.Errorf("%w: purpose %q", ErrBootstrapMalformed, doc.Purpose)
	}
	if !strings.EqualFold(doc.TenantID, anchor.TenantID) || !strings.EqualFold(doc.DeviceID, anchor.DeviceID) {
		return nil, lastSeq, ErrBootstrapBinding
	}
	if doc.IssuedAt.IsZero() || now.Before(doc.IssuedAt.Add(-ticketSkew)) {
		return nil, lastSeq, fmt.Errorf("%w: issued in the future", ErrBootstrapStale)
	}
	if now.After(doc.IssuedAt.Add(protocol.PatchKeyBootstrapMaxAge)) {
		return nil, lastSeq, fmt.Errorf("%w: issued %s ago", ErrBootstrapStale, now.Sub(doc.IssuedAt).Round(time.Minute))
	}
	// The sequence never goes backwards: a device told a sequence at
	// enrollment keeps asking only for rotations after it.
	if doc.Seq < 0 || doc.Seq < lastSeq {
		return nil, lastSeq, fmt.Errorf("%w: sequence %d is below the device's %d", ErrBootstrapMalformed, doc.Seq, lastSeq)
	}

	if len(doc.Keys) == 0 {
		return nil, lastSeq, fmt.Errorf("%w: no keys", ErrBootstrapKeys)
	}
	if len(doc.Keys) > maxPinnedKeys {
		return nil, lastSeq, fmt.Errorf("%w: more than %d keys", ErrBootstrapKeys, maxPinnedKeys)
	}
	next := make([]ed25519.PublicKey, 0, len(doc.Keys))
	seen := map[string]bool{}
	for _, k := range doc.Keys {
		if len(k) != ed25519.PublicKeySize {
			return nil, lastSeq, fmt.Errorf("%w: key is not %d bytes", ErrBootstrapKeys, ed25519.PublicKeySize)
		}
		if seen[string(k)] {
			continue
		}
		seen[string(k)] = true
		next = append(next, ed25519.PublicKey(append([]byte(nil), k...)))
	}
	return next, doc.Seq, nil
}

// KeyBootstrapper is optionally implemented by the KeyStore: a store that can
// take a bootstrap document while it pins no patch key. It is asserted at call
// time so existing stores keep compiling.
type KeyBootstrapper interface {
	// NeedsBootstrap reports whether no patch key is pinned.
	NeedsBootstrap() bool
	Bootstrap(protocol.SignedPatchKeyBootstrap) error
}

// needsKeyBootstrap reports whether the sync request should ask for a
// bootstrap.
func (m *Manager) needsKeyBootstrap() bool {
	b, ok := m.opt.Keys.(KeyBootstrapper)
	return ok && b.NeedsBootstrap()
}

// applyKeyBootstrap applies a bootstrap document, if one came. A failure keeps
// the device keyless and is logged; the next sync asks again.
func (m *Manager) applyKeyBootstrap(doc *protocol.SignedPatchKeyBootstrap) {
	if doc == nil || m.opt.Keys == nil {
		return
	}
	b, ok := m.opt.Keys.(KeyBootstrapper)
	if !ok {
		return
	}
	if err := b.Bootstrap(*doc); err != nil {
		m.log.Warn("patch key bootstrap not applied", "err", err)
		return
	}
	m.log.Info("patch signing keys pinned from the server's bootstrap; patch installs are now possible", "seq", m.opt.Keys.Seq())
}
