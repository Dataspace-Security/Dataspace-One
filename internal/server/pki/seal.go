// Package pki issues and verifies the certificates agents authenticate with.
//
// Each tenant has its own issuing CA and the tenant is determined by which CA
// signed the chain, never by a field inside a certificate; see
// docs/adr/0006-per-tenant-issuing-ca.md.
package pki

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Sealer protects secrets at rest: CA private keys, bundle signing keys, EDM
// salts, SIEM webhook secrets, OIDC client secrets.
//
// Two implementations. AESSealer holds a key in this process; EnvelopeSealer
// holds none and asks the customer's own key manager to unwrap a data key. The
// interface is here so neither becomes a special case in the issuing code.
//
// # Why these take a context
//
// They did not, for a long time, and the interface was described in this very
// comment as the seam a KMS would be fitted at. It could not have been: an
// implementation that makes a network call behind a context-free signature has
// no way to be cancelled, no way to inherit a request deadline, and no way to
// be drained at shutdown. A KMS outage would then have turned every enrollment
// into a goroutine waiting on a socket with nobody able to stop it.
//
// The local sealer ignores the context entirely, which is fine and is the point
// of a seam: the caller passes one because the caller cannot know which sealer
// it has.
type Sealer interface {
	Seal(ctx context.Context, plaintext []byte) ([]byte, error)
	Open(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// Fingerprinter is implemented by sealers that hold their own key material and
// can therefore name it.
//
// Optional on purpose. A KMS-backed sealer never sees a key, so it cannot answer
// this, and the deployment-key check does not depend on it -- the check is
// "open the canary", which works either way. The fingerprint exists so that a
// mismatch can be reported as two identifiers an operator can compare rather
// than as "it did not work".
type Fingerprinter interface {
	// Fingerprint names the key without revealing it.
	Fingerprint() []byte
}

// AESSealer is AES-256-GCM under a locally held key.
type AESSealer struct {
	aead        cipher.AEAD
	fingerprint []byte
}

// NewAESSealer builds a sealer from a 32-byte key.
func NewAESSealer(key []byte) (*AESSealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("pki: key encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pki: aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pki: gcm: %w", err)
	}
	// Domain-separated so the digest cannot be compared against one taken of the
	// same bytes used for some other purpose, and truncated because eight bytes
	// is plenty to tell two keys apart in an error message. Over a 256-bit random
	// key this is not brute-forceable, which is what makes it safe to log.
	sum := sha256.Sum256(append([]byte("dataspace-dlp:kek:v1:"), key...))
	return &AESSealer{aead: aead, fingerprint: sum[:8]}, nil
}

// Fingerprint names the key this sealer holds. Safe to log.
func (s *AESSealer) Fingerprint() []byte { return s.fingerprint }

func (s *AESSealer) Seal(_ context.Context, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("pki: nonce: %w", err)
	}
	// Nonce is prefixed rather than stored separately: one column, and no way to
	// pair the wrong nonce with a ciphertext during a restore.
	return s.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (s *AESSealer) Open(_ context.Context, ciphertext []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(ciphertext) < n {
		return nil, errors.New("pki: sealed value is too short")
	}
	plaintext, err := s.aead.Open(nil, ciphertext[:n], ciphertext[n:], nil)
	if err != nil {
		// Deliberately opaque. A distinguishable failure here tells an attacker
		// with database access whether they have guessed the KEK.
		return nil, errors.New("pki: could not open sealed value")
	}
	return plaintext, nil
}
