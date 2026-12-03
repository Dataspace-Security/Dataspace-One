// Package held checks a package the operator already has before that
// package is allowed into the catalogue. A hash mismatch or a signature
// that does not verify returns an error and writes nothing.
package held

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

// ErrHash means the file is not the digest the operator named.
var ErrHash = errors.New("held: the file hash does not match")

// ErrSignature means the detached signature does not verify.
var ErrSignature = errors.New("held: the signature does not verify")

// ErrEmpty means there is no file to admit.
var ErrEmpty = errors.New("held: the file is empty")

// Admit returns the hex SHA-256 of file when it matches claimedHex and sig
// verifies over the file bytes under pub. The caller must not write a
// catalogue row when this returns an error.
func Admit(file []byte, claimedHex string, pub ed25519.PublicKey, sig []byte) (string, error) {
	if len(file) == 0 {
		return "", ErrEmpty
	}
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return "", ErrSignature
	}
	sum := sha256.Sum256(file)
	got := hex.EncodeToString(sum[:])
	claimed := strings.ToLower(strings.TrimSpace(claimedHex))
	if len(claimed) != len(got) || subtle.ConstantTimeCompare([]byte(got), []byte(claimed)) != 1 {
		return "", ErrHash
	}
	if !ed25519.Verify(pub, file, sig) {
		return "", ErrSignature
	}
	return got, nil
}
