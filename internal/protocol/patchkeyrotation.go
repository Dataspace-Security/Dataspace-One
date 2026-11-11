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
