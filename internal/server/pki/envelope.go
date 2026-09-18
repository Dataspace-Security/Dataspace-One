package pki

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Wrapper is whatever holds the customer's key. It never sees a secret of ours:
// the only thing handed to it is a 32-byte data key.
//
// Narrow on purpose. A bank's key manager might be Vault, a cloud KMS, or an
// HSM behind PKCS#11, and the only thing this codebase needs from any of them is
// "encrypt these 32 bytes" and "decrypt them back".
type Wrapper interface {
	Wrap(ctx context.Context, dek []byte) (wrapped []byte, err error)
	Unwrap(ctx context.Context, wrapped []byte) (dek []byte, err error)
	// Name identifies the key for logs and the console. Never a secret.
	Name() string
}

// envelopeMagic marks a value sealed by EnvelopeSealer.
//
// The local sealer's Open is deliberately opaque, so that an attacker holding
// the database cannot tell whether they have guessed the key. This prefix gives
// up nothing to that attacker -- knowing the scheme does not help guess a key
// that lives in an HSM -- and it buys the operator a great deal: "this value was
// sealed against your key manager and you are holding a local key" is a
// two-minute fix, where "could not open sealed value" is an afternoon.
var envelopeMagic = [4]byte{'D', 'S', 'K', 'W'}

// ErrNotEnveloped means the value was not sealed by this scheme. Named, because
// the caller that can act on it is an operator who has the two configurations
// the wrong way round.
var ErrNotEnveloped = errors.New("pki: value was not sealed against a key manager")

// ErrKeyUnavailable means the key was never consulted: the key manager could not
// be reached, or refused. It is emphatically not "the key is wrong".
//
// The distinction is the most consequential one in this file. Every caller that
// treats a failed Open as a key mismatch is, with a key manager, one network
// blip away from concluding that the deployment's key has changed -- and the
// remedy an operator reaches for when told that is the flag that abandons every
// secret in the database. A sealer that cannot reach its key manager must say so
// in a way that cannot be mistaken for a decryption failure.
var ErrKeyUnavailable = errors.New("pki: key manager could not be consulted")

// dekSize is 32 bytes: AES-256, matching the local sealer so that a deployment
// moving between the two is not also changing its cipher strength.
const dekSize = 32

// maxWrapped bounds the wrapped-key field when parsing. A wrapped 32-byte key is
// a hundred or so bytes in every scheme worth supporting; this is only here so
// that a corrupt length prefix cannot ask for an enormous allocation.
const maxWrapped = 4096

// EnvelopeSealer encrypts with a fresh data key per value and has the customer's
// key manager wrap that data key.
//
// # Why envelope rather than sending the secret to the KMS
//
// Two reasons, and the first is the one a bank's security team asks about: the
// plaintext of a tenant CA private key never leaves this process. The key
// manager only ever sees 32 random bytes, so the customer's audit log of their
// own KMS does not become a record of every secret we hold.
//
// The second is mundane. Key managers cap the size of what they will encrypt
// directly, and "it worked until somebody uploaded a larger dataset" is a poor
// failure mode.
//
// # No cache
//
// Every Open is a round trip. A cache of unwrapped data keys would be a copy, in
// our memory, of exactly the key material the customer moved to a key manager in
// order to stop us holding -- and the whole value of customer-managed keys is
// that revoking access in their KMS actually revokes it. Caching would mean a
// revoked key kept working until a process restart.
//
// It is affordable because nothing here is on a hot path: a CA key is opened at
// enrollment and renewal, a signing key when a bundle is published, a salt when
// one is compiled. A fleet of five thousand endpoints renewing monthly is about
// a hundred and seventy unwraps a day.
type EnvelopeSealer struct {
	w Wrapper
}

// NewEnvelopeSealer builds a sealer over a key manager.
func NewEnvelopeSealer(w Wrapper) (*EnvelopeSealer, error) {
	if w == nil {
		return nil, errors.New("pki: envelope sealer needs a key manager")
	}
	return &EnvelopeSealer{w: w}, nil
}

// KeyName reports which managed key this sealer uses. Safe to log.
func (s *EnvelopeSealer) KeyName() string { return s.w.Name() }

// EnvelopeSealer deliberately does not implement Fingerprinter. It holds no key
// material, so there is nothing it could honestly fingerprint -- and the
// deployment-key check does not need one, because it opens a canary.

func (s *EnvelopeSealer) Seal(ctx context.Context, plaintext []byte) ([]byte, error) {
	dek := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("pki: data key: %w", err)
	}
	// Best effort, and worth being precise about what it is not: the expanded key
	// schedule inside the cipher still holds the key, and Go's collector may have
	// copied the slice. This clears the one copy we can name.
	defer clear(dek)

	wrapped, err := s.w.Wrap(ctx, dek)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyUnavailable, err)
	}
	if len(wrapped) == 0 || len(wrapped) > maxWrapped {
		return nil, fmt.Errorf("pki: key manager returned a %d-byte wrapped key", len(wrapped))
	}

	aead, err := aeadFor(dek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("pki: nonce: %w", err)
	}

	// The header is authenticated as additional data.
	//
	// Defence in depth, and worth being honest about: it is not what stops one
	// row's wrapped key being paired with another row's ciphertext today. The
	// per-record data key already does that, because two records never share one
	// and the tag fails before the additional data is consulted. Mutation testing
	// proved as much -- removing this binding broke no test, and the test that
	// claimed to cover it was renamed to say what it actually shows.
	//
	// It stays because it is free, because it is the correct construction, and
	// because the property it guards is one a future change could otherwise
	// silently remove: the day somebody caches or derives a data key rather than
	// generating one, this is what keeps the records from being interchangeable.
	header := envelopeHeader(wrapped)
	out := make([]byte, 0, len(header)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, header...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, header), nil
}

func (s *EnvelopeSealer) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	header, wrapped, rest, err := parseEnvelope(sealed)
	if err != nil {
		return nil, err
	}

	dek, err := s.w.Unwrap(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyUnavailable, err)
	}
	defer clear(dek)
	if len(dek) != dekSize {
		return nil, fmt.Errorf("pki: key manager returned a %d-byte data key, want %d", len(dek), dekSize)
	}

	aead, err := aeadFor(dek)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(rest) < n {
		return nil, errors.New("pki: sealed value is too short")
	}
	plaintext, err := aead.Open(nil, rest[:n], rest[n:], header)
	if err != nil {
		// Opaque, for the same reason the local sealer's is.
		return nil, errors.New("pki: could not open sealed value")
	}
	return plaintext, nil
}

func aeadFor(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("pki: aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pki: gcm: %w", err)
	}
	return aead, nil
}

// envelopeHeader is magic || uint16 length || wrapped key.
func envelopeHeader(wrapped []byte) []byte {
	h := make([]byte, 0, len(envelopeMagic)+2+len(wrapped))
	h = append(h, envelopeMagic[:]...)
	h = binary.BigEndian.AppendUint16(h, uint16(len(wrapped)))
	return append(h, wrapped...)
}

func parseEnvelope(sealed []byte) (header, wrapped, rest []byte, err error) {
	const prefix = len(envelopeMagic) + 2
	if len(sealed) < prefix || [4]byte(sealed[:4]) != envelopeMagic {
		return nil, nil, nil, ErrNotEnveloped
	}
	n := int(binary.BigEndian.Uint16(sealed[4:6]))
	if n == 0 || n > maxWrapped || len(sealed) < prefix+n {
		return nil, nil, nil, errors.New("pki: sealed value has a corrupt key manager header")
	}
	return sealed[:prefix+n], sealed[prefix : prefix+n], sealed[prefix+n:], nil
}

// Wrapper exposes the key manager behind this sealer, so that wiring code can
// ask it for a health check without this package growing a dependency on any
// particular one.
func (s *EnvelopeSealer) Wrapper() Wrapper { return s.w }
