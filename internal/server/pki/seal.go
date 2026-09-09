// Package pki issues and verifies the certificates agents authenticate with.
//
// Each tenant has its own issuing CA and the tenant is determined by which CA
// signed the chain, never by a field inside a certificate; see
// docs/adr/0006-per-tenant-issuing-ca.md.
package pki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Sealer protects CA private keys at rest.
//
// The SaaS edition backs this with a KMS; the private edition uses a
// customer-held key. The interface is here so neither one becomes a special
// case in the issuing code.
type Sealer interface {
	Seal(plaintext []byte) ([]byte, error)
	Open(ciphertext []byte) ([]byte, error)
}

// AESSealer is AES-256-GCM under a locally held key.
type AESSealer struct{ aead cipher.AEAD }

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
	return &AESSealer{aead: aead}, nil
}

func (s *AESSealer) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("pki: nonce: %w", err)
	}
	// Nonce is prefixed rather than stored separately: one column, and no way to
	// pair the wrong nonce with a ciphertext during a restore.
	return s.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (s *AESSealer) Open(ciphertext []byte) ([]byte, error) {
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
