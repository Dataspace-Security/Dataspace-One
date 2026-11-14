package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Patch signing key rotation.
//
// A rotation document is signed by a key the device ALREADY pins, so trust
// chains forward from enrollment and a network attacker cannot introduce a key.
// It is applied strictly in sequence (no skipping, no replay) and the context
// prefix on the signed bytes keeps a ticket or manifest signature from ever
// verifying as a rotation document. The result may never be an empty key set.
//
// It cannot recover from theft of a currently pinned private key: the thief can
// sign a rotation too. That case needs the device to re-enroll.

const (
	// maxRotationAdds bounds the keys one document may add.
	maxRotationAdds = 8
	// maxPinnedKeys bounds the pinned set after a rotation.
	maxPinnedKeys = 16
)

// Rotation failures. Each wraps ErrUnverifiedPatch.
var (
	ErrRotationSignature = fmt.Errorf("%w: key rotation signature does not verify under a pinned key", ErrUnverifiedPatch)
	ErrRotationMalformed = fmt.Errorf("%w: key rotation document is malformed", ErrUnverifiedPatch)
	ErrRotationSeq       = fmt.Errorf("%w: key rotation is out of sequence", ErrUnverifiedPatch)
	ErrRotationExpired   = fmt.Errorf("%w: key rotation is outside its validity window", ErrUnverifiedPatch)
	ErrRotationKeys      = fmt.Errorf("%w: key rotation would leave an invalid key set", ErrUnverifiedPatch)
)

// KeyRing is the live, concurrency-safe set of pinned patch signing keys.
type KeyRing struct {
	mu   sync.RWMutex
	keys []ed25519.PublicKey
}

// NewKeyRing returns a ring holding a copy of keys.
func NewKeyRing(keys []ed25519.PublicKey) *KeyRing {
	r := &KeyRing{}
	r.Set(keys)
	return r
}

// Snapshot returns a copy of the current keys.
func (r *KeyRing) Snapshot() []ed25519.PublicKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ed25519.PublicKey, len(r.keys))
	copy(out, r.keys)
	return out
}

// Set replaces the keys with a copy of keys.
func (r *KeyRing) Set(keys []ed25519.PublicKey) {
	cp := make([]ed25519.PublicKey, len(keys))
	copy(cp, keys)
	r.mu.Lock()
	r.keys = cp
	r.mu.Unlock()
}

// keyList is the key set VerifyTicket checks against.
func (t Trust) keyList() []ed25519.PublicKey {
	if t.Ring != nil {
		return t.Ring.Snapshot()
	}
	return t.Keys
}

// KeyStore applies and remembers key rotations. The agent implements it by
// persisting the identity before the live ring changes.
type KeyStore interface {
	Rotate(protocol.SignedPatchKeyRotation) error
	Seq() int64
}

// ApplyRotation validates s against the current pinned keys and the last
// applied sequence and returns the next key set and sequence. It changes
// nothing; the caller persists the result and then swaps it in.
func ApplyRotation(current []ed25519.PublicKey, lastSeq int64, s protocol.SignedPatchKeyRotation, now time.Time) ([]ed25519.PublicKey, int64, error) {
	if len(current) == 0 {
		return nil, lastSeq, ErrNoPinnedKey
	}
	if len(s.Doc) == 0 || len(s.Signature) != ed25519.SignatureSize {
		return nil, lastSeq, ErrRotationSignature
	}
	signed := protocol.PatchKeyRotationSignedBytes(s.Doc)
	verified := false
	for _, k := range current {
		if len(k) != ed25519.PublicKeySize {
			continue
		}
		if manifest.KeyID(k) != s.SignerKeyID {
			continue
		}
		if ed25519.Verify(k, signed, s.Signature) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, lastSeq, ErrRotationSignature
	}

	var doc protocol.PatchKeyRotation
	dec := json.NewDecoder(bytes.NewReader(s.Doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, lastSeq, fmt.Errorf("%w: %v", ErrRotationMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, lastSeq, fmt.Errorf("%w: trailing data after document", ErrRotationMalformed)
	}
	if doc.V != protocol.PatchKeyRotationVersion {
		return nil, lastSeq, fmt.Errorf("%w: unsupported version %d", ErrRotationMalformed, doc.V)
	}

	if doc.Seq != lastSeq+1 {
		return nil, lastSeq, fmt.Errorf("%w: got seq %d, expected %d", ErrRotationSeq, doc.Seq, lastSeq+1)
	}
	if now.Before(doc.IssuedAt.Add(-ticketSkew)) {
		return nil, lastSeq, fmt.Errorf("%w: issued in the future", ErrRotationExpired)
	}
	if !doc.NotAfter.IsZero() && now.After(doc.NotAfter) {
		return nil, lastSeq, fmt.Errorf("%w: expired", ErrRotationExpired)
	}

	if len(doc.AddKeys) > maxRotationAdds {
		return nil, lastSeq, fmt.Errorf("%w: more than %d added keys", ErrRotationKeys, maxRotationAdds)
	}
	for _, k := range doc.AddKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, lastSeq, fmt.Errorf("%w: added key is not %d bytes", ErrRotationKeys, ed25519.PublicKeySize)
		}
	}

	revoke := make(map[string]bool, len(doc.RevokeKeyIDs))
	for _, id := range doc.RevokeKeyIDs {
		revoke[id] = true
	}
	next := make([]ed25519.PublicKey, 0, len(current)+len(doc.AddKeys))
	seen := map[string]bool{}
	add := func(k ed25519.PublicKey) {
		if seen[string(k)] {
			return
		}
		seen[string(k)] = true
		next = append(next, k)
	}
	for _, k := range current {
		if len(k) != ed25519.PublicKeySize || revoke[manifest.KeyID(k)] {
			continue
		}
		add(append(ed25519.PublicKey(nil), k...))
	}
	for _, k := range doc.AddKeys {
		add(ed25519.PublicKey(append([]byte(nil), k...)))
	}
	if len(next) == 0 {
		return nil, lastSeq, fmt.Errorf("%w: no keys would remain", ErrRotationKeys)
	}
	if len(next) > maxPinnedKeys {
		return nil, lastSeq, fmt.Errorf("%w: more than %d pinned keys", ErrRotationKeys, maxPinnedKeys)
	}
	return next, doc.Seq, nil
}

// applyKeyRotations applies the documents in order and stops at the first
// failure. A failure keeps the old keys and is logged; ticket handling goes on.
func (m *Manager) applyKeyRotations(docs []protocol.SignedPatchKeyRotation) {
	if len(docs) == 0 || m.opt.Keys == nil {
		return
	}
	for _, d := range docs {
		if err := m.opt.Keys.Rotate(d); err != nil {
			m.log.Warn("patch key rotation not applied; keeping the current keys", "err", err)
			return
		}
		m.log.Info("patch signing keys rotated", "seq", m.opt.Keys.Seq())
	}
}
