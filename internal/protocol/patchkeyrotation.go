package protocol

import "time"

// PatchKeyRotationVersion is the only rotation document version defined.
const PatchKeyRotationVersion = 1

// PatchKeyRotationContext prefixes the signed bytes of a rotation document.
// It is domain separation: a ticket or manifest signature over the same bytes
// can never verify as a rotation document, and the reverse.
const PatchKeyRotationContext = "dssone-patch-key-rotation-v1\x00"

// PatchKeyRotation changes the set of patch signing keys a device pins. It is
// signed by a key the device ALREADY pins, so trust chains forward from
// enrollment. Seq starts at 1 and is applied strictly in order.
type PatchKeyRotation struct {
	V        int       `json:"v"`
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// NotAfter bounds when the document may still be applied; zero means no
	// bound.
	NotAfter time.Time `json:"not_after"`
	// AddKeys are raw 32-byte Ed25519 public keys to pin.
	AddKeys [][]byte `json:"add_keys"`
	// RevokeKeyIDs are manifest key ids to stop trusting.
	RevokeKeyIDs []string `json:"revoke_key_ids"`
	Reason       string   `json:"reason"`
}

// SignedPatchKeyRotation carries the exact signed bytes of a PatchKeyRotation.
// The signature covers PatchKeyRotationSignedBytes(Doc).
type SignedPatchKeyRotation struct {
	Doc         []byte `json:"doc"`
	Signature   []byte `json:"signature"`
	SignerKeyID string `json:"signer_key_id"`
}

// PatchKeyRotationSignedBytes returns the bytes that are signed and verified:
// the context prefix followed by the document.
func PatchKeyRotationSignedBytes(doc []byte) []byte {
	out := make([]byte, 0, len(PatchKeyRotationContext)+len(doc))
	out = append(out, PatchKeyRotationContext...)
	return append(out, doc...)
}

// Patch key bootstrap.
//
// A device that enrolled while the patch control plane was off pins no patch
// key, so it can never accept a rotation (a rotation must be signed by a key it
// already pins). The bootstrap closes that gap: the server hands such a device
// the current patch signing public keys in a document signed by the tenant's
// policy-bundle key, the other key the device pinned at enrollment. The agent
// takes it only while it pins no patch key at all; once one is pinned, only
// rotations change the set.

// PatchKeyBootstrapVersion is the only bootstrap document version defined.
const PatchKeyBootstrapVersion = 1

// PatchKeyBootstrapPurpose is the purpose field every bootstrap document
// carries, so no other document signed by the bundle key reads as one.
const PatchKeyBootstrapPurpose = "patch-key-bootstrap"

// PatchKeyBootstrapContext prefixes the signed bytes of a bootstrap document:
// domain separation from bundles, grants and every other document the bundle
// key signs.
const PatchKeyBootstrapContext = "dssone-patch-key-bootstrap-v1\x00"

// PatchKeyBootstrapMaxAge is how old (by IssuedAt) a bootstrap document may be
// when the device applies it. The server signs a fresh one on each sync.
const PatchKeyBootstrapMaxAge = 24 * time.Hour

// PatchKeyBootstrap is the bootstrap document: the deployment's current patch
// signing keys, for one device of one tenant.
type PatchKeyBootstrap struct {
	V        int    `json:"v"`
	Purpose  string `json:"purpose"`
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	// Seq is the rotation sequence Keys already reflect; the device adopts it
	// and asks only for later rotations.
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// Keys are raw 32-byte Ed25519 public keys to pin.
	Keys [][]byte `json:"keys"`
}

// SignedPatchKeyBootstrap carries the exact signed bytes of a
// PatchKeyBootstrap. The signature, by the tenant's bundle signing key, covers
// PatchKeyBootstrapSignedBytes(Doc).
type SignedPatchKeyBootstrap struct {
	Doc       []byte `json:"doc"`
	Signature []byte `json:"signature"`
}

// PatchKeyBootstrapSignedBytes returns the bytes that are signed and verified:
// the context prefix followed by the document.
func PatchKeyBootstrapSignedBytes(doc []byte) []byte {
	out := make([]byte, 0, len(PatchKeyBootstrapContext)+len(doc))
	out = append(out, PatchKeyBootstrapContext...)
	return append(out, doc...)
}
