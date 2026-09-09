package pki

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
)

// TokenPrefix marks an enrollment token in logs, tickets, and repositories.
// Secret scanners key off fixed prefixes, so this is what lets one be caught
// after someone pastes an installer command into a chat channel.
const TokenPrefix = "dsdlp_ent_"

const tokenEntropyBytes = 32

var tokenEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewEnrollmentToken returns a token and the hash to store.
//
// The plaintext is returned exactly once, at creation, and is never stored: a
// database dump must not yield working enrollment credentials.
func NewEnrollmentToken() (plaintext string, hash []byte, err error) {
	raw := make([]byte, tokenEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("pki: generate enrollment token: %w", err)
	}
	// Base32 uppercase: unambiguous when read off a screen or dictated to
	// someone imaging a laptop.
	plaintext = TokenPrefix + tokenEncoding.EncodeToString(raw)
	return plaintext, HashEnrollmentToken(plaintext), nil
}

// HashEnrollmentToken hashes a token for lookup and comparison.
//
// Plain SHA-256, not bcrypt or argon2. Those exist to make guessing a
// low-entropy human-chosen password expensive; this value carries 256 bits from
// crypto/rand, so there is nothing to guess, and a fast hash is what allows the
// lookup to be a single indexed query rather than a scan over every candidate
// row comparing slow hashes.
func HashEnrollmentToken(plaintext string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plaintext)))
	return sum[:]
}

// RedactToken renders a token safe to log or display after creation.
func RedactToken(plaintext string) string {
	body := strings.TrimPrefix(strings.TrimSpace(plaintext), TokenPrefix)
	if len(body) <= 4 {
		return TokenPrefix + "…"
	}
	return TokenPrefix + "…" + body[len(body)-4:]
}
