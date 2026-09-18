package pki

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
)

// ErrBadSignature is returned when a payload does not verify.
var ErrBadSignature = errors.New("pki: signature does not verify")

// SigningKey signs policy bundles.
//
// Ed25519: small signatures on something distributed to every endpoint, fast
// verification on the agent, and no parameter choices to get wrong.
//
// This is a different key from the tenant's issuing CA on purpose. One key
// serving two protocols means a weakness in either one forges for both, and the
// two have very different rotation needs -- a CA rotation is a fleet-wide event,
// a signing key rotation is not.
type SigningKey struct {
	Public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func NewSigningKey() (*SigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate signing key: %w", err)
	}
	return &SigningKey{Public: pub, private: priv}, nil
}

// Seal returns the public key and the sealed private key for storage.
func (k *SigningKey) Seal(ctx context.Context, s Sealer) (public, sealedPrivate []byte, err error) {
	sealedPrivate, err = s.Seal(ctx, k.private)
	if err != nil {
		return nil, nil, err
	}
	return k.Public, sealedPrivate, nil
}

func LoadSigningKey(ctx context.Context, public, sealedPrivate []byte, s Sealer) (*SigningKey, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pki: stored public key is %d bytes, want %d",
			len(public), ed25519.PublicKeySize)
	}
	priv, err := s.Open(ctx, sealedPrivate)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("pki: stored signing key has the wrong length")
	}
	return &SigningKey{Public: ed25519.PublicKey(public), private: ed25519.PrivateKey(priv)}, nil
}

// Sign signs a payload. The caller signs the exact bytes it intends to store
// and transmit -- never a re-serialisation, which would make verification
// depend on reproducing a marshalling byte for byte.
func (k *SigningKey) Sign(payload []byte) []byte {
	return ed25519.Sign(k.private, payload)
}

// Verify checks a signature against a public key. Exported because the agent
// runs exactly this check against its pinned key.
func Verify(public ed25519.PublicKey, payload, signature []byte) error {
	if len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("pki: public key is %d bytes, want %d", len(public), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(public, payload, signature) {
		return ErrBadSignature
	}
	return nil
}
