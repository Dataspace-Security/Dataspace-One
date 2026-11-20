package protocol

import (
	"crypto/sha256"
	"encoding/binary"
)

// RecoverRequest asks for a new certificate when the current one has expired.
//
// Ordinary renewal is an mTLS call, so a device whose certificate lapsed while
// it was offline -- a laptop on leave, a machine in a drawer -- cannot make it:
// the handshake fails before the request is read. Recovery is the way back that
// needs no person and no new token. The device presents the expired certificate
// as data and proves it still holds that certificate's private key by signing
// the request with it; the server answers only for a certificate it issued and
// that has not been revoked or replaced, however long ago it lapsed.
type RecoverRequest struct {
	// Certificate is the expired certificate, DER.
	Certificate []byte `json:"certificate"`
	// CSR is the request for the new certificate, for a fresh key.
	CSR []byte `json:"csr"`
	// Proof is an ECDSA signature (ASN.1) by the expired certificate's key over
	// RecoveryDigest(Certificate, CSR).
	Proof []byte `json:"proof"`
}

// RecoveryDigest is what the proof signs. It binds the signature to this
// certificate and to this request, so a signature captured from one recovery
// cannot be reused to obtain a certificate for a different key.
func RecoveryDigest(certDER, csrDER []byte) []byte {
	h := sha256.New()
	h.Write([]byte("dssone-recover-v1\x00"))
	for _, part := range [][]byte{certDER, csrDER} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return h.Sum(nil)
}
