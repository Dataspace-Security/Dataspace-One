// Package uninstallcode is the per-device code that lets an administrator
// remove a tamper-protected agent, and the check the agent runs on it.
//
// The server never stores a code. It holds one random key per tenant, sealed
// under the deployment key, and derives a device's code from it:
//
//	code = base32(HMAC-SHA256(tenant key, "dssone-uninstall:v1" | device | generation))[:16]
//
// so revealing a code is a computation, and rotating every code in a tenant is
// one new key and a generation bump. Sixteen Crockford base32 characters are 80
// bits: typed as XXXX-XXXX-XXXX-XXXX, which is shorter than a BitLocker
// recovery key and still far past guessing.
//
// The agent never receives the code either. It receives a verifier -- SHA-256
// over a domain label, its own device id, the generation and the code -- inside
// the signed settings it already trusts, so it can check a code with no network.
// The device id and generation are the salt: unique per device and per
// rotation, so one verifier says nothing about another, and 80 bits behind a
// salted hash is not a search anyone finishes.
//
// Shared by the server (which derives) and the agent (which checks), so the two
// cannot disagree about normalisation.
package uninstallcode

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strconv"
	"strings"
)

// Length is the number of significant characters in a code.
const Length = 16

// KeySize is the size of a tenant's uninstall key.
const KeySize = 32

// Algorithm names the verifier construction, so a later one can be told apart.
const Algorithm = "sha256-v1"

// crockford is Crockford's base32 alphabet: no I, L, O or U, so a code read
// aloud over a phone cannot be mistyped into a different valid one.
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// ErrMalformed means the input is not shaped like a code at all.
var ErrMalformed = errors.New("uninstallcode: not a valid uninstall code")

// Derive returns a device's code for one generation, formatted for a person.
func Derive(key []byte, deviceID string, generation int) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dssone-uninstall:v1\x00"))
	mac.Write([]byte(strings.ToLower(deviceID)))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.Itoa(generation)))
	raw := crockford.EncodeToString(mac.Sum(nil))[:Length]
	return Format(raw)
}

// Format groups a normalised code in fours: ABCD-EFGH-JKMN-PQRS.
func Format(code string) string {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Normalize turns what a person typed into the canonical code: case folded,
// separators and spaces dropped, and the letters Crockford reads as digits
// (O as 0, I and L as 1) mapped, so a code read off a screen by someone else
// still works.
func Normalize(typed string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			continue
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		}
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", r) {
			return "", ErrMalformed
		}
		b.WriteRune(r)
	}
	if b.Len() != Length {
		return "", ErrMalformed
	}
	return b.String(), nil
}

// Verifier is what an agent holds to check a code offline.
type Verifier struct {
	Algorithm  string `json:"algorithm"`
	Generation int    `json:"generation"`
	// Hash is SHA-256 over the domain label, the device id, the generation and
	// the normalised code.
	Hash []byte `json:"hash"`
}

// NewVerifier builds the verifier for a device's code.
func NewVerifier(deviceID string, generation int, code string) (Verifier, error) {
	norm, err := Normalize(code)
	if err != nil {
		return Verifier{}, err
	}
	return Verifier{Algorithm: Algorithm, Generation: generation, Hash: digest(deviceID, generation, norm)}, nil
}

// Check reports whether typed is the code this verifier was made from, for
// this device. Constant time in the comparison; a malformed input is simply
// wrong.
func (v Verifier) Check(deviceID, typed string) bool {
	if v.Algorithm != Algorithm || len(v.Hash) != sha256.Size {
		return false
	}
	norm, err := Normalize(typed)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(v.Hash, digest(deviceID, v.Generation, norm)) == 1
}

func digest(deviceID string, generation int, normalized string) []byte {
	h := sha256.New()
	h.Write([]byte("dssone-uninstall-verifier:v1\x00"))
	h.Write([]byte(strings.ToLower(deviceID)))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(generation)))
	h.Write([]byte{0})
	h.Write([]byte(normalized))
	return h.Sum(nil)
}
