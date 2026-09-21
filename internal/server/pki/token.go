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

// ServiceAccountTokenPrefix marks a service-account API token the same way:
// scanner-detectable, and distinct from TokenPrefix so the two credential
// types are never confused reading a log line or a leaked-secret alert. An
// enrollment token only ever adds a device; this authenticates a script or
// integration as a console principal, which is the more consequential of the
// two to have flagged correctly.
const ServiceAccountTokenPrefix = "dsdlp_sat_"

const tokenEntropyBytes = 32

var tokenEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewToken returns a random, prefixed credential and the hash to store.
//
// The plaintext is returned exactly once, at creation, and is never stored: a
// database dump must not yield working credentials. Shared by every bearer
// credential this package mints -- enrollment tokens and service-account
// tokens today -- so the entropy, encoding, and never-store-the-plaintext
// discipline is one implementation rather than one per credential type that
// could quietly drift apart.
func NewToken(prefix string) (plaintext string, hash []byte, err error) {
	raw := make([]byte, tokenEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("pki: generate token: %w", err)
	}
	// Base32 uppercase: unambiguous when read off a screen or dictated to
	// someone imaging a laptop.
	plaintext = prefix + tokenEncoding.EncodeToString(raw)
	return plaintext, HashToken(plaintext), nil
}

// NewEnrollmentToken returns a token and the hash to store.
func NewEnrollmentToken() (plaintext string, hash []byte, err error) {
	return NewToken(TokenPrefix)
}

// NewServiceAccountToken returns a service-account API token and the hash to
// store.
func NewServiceAccountToken() (plaintext string, hash []byte, err error) {
	return NewToken(ServiceAccountTokenPrefix)
}

// HashToken hashes a token for lookup and comparison.
//
// Plain SHA-256, not bcrypt or argon2. Those exist to make guessing a
// low-entropy human-chosen password expensive; this value carries 256 bits from
// crypto/rand, so there is nothing to guess, and a fast hash is what allows the
// lookup to be a single indexed query rather than a scan over every candidate
// row comparing slow hashes.
func HashToken(plaintext string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plaintext)))
	return sum[:]
}

// HashEnrollmentToken hashes an enrollment token for lookup and comparison.
func HashEnrollmentToken(plaintext string) []byte { return HashToken(plaintext) }

// RedactToken renders a token safe to log or display after creation, keeping
// only its prefix and a short tail an operator can match against a ticket.
func RedactToken(plaintext, prefix string) string {
	body := strings.TrimPrefix(strings.TrimSpace(plaintext), prefix)
	if len(body) <= 4 {
		return prefix + "…"
	}
	return prefix + "…" + body[len(body)-4:]
}
