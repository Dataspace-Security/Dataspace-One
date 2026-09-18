// Package license is the offline licence document: what one says, how it is
// signed, and how a deployment reads it back.
//
// # Offline, because the deployments that need a licence cannot phone home
//
// The private edition runs inside a bank, frequently on a network with no route
// to the internet at all. A licence server is not available to it on the day it
// is installed and will not be available to it in year three, so entitlement has
// to travel as a file: the vendor signs it, the customer copies it in, and the
// deployment verifies it with a public key compiled into the binary.
//
// # This is a commercial control, not a security boundary
//
// Anyone holding the binary can replace the public key and rebuild, and we hand
// customers the binary. Nothing here resists that and nothing here tries to; a
// licence check that a determined customer cannot remove would have to be
// obfuscated, and obfuscated code in the control plane of a data-protection
// product is a worse trade than the revenue it protects. What this does is make
// the entitlement unambiguous and accidental overuse visible -- a fleet that has
// grown past what was bought, a licence that lapsed in March and nobody noticed.
// Deliberate circumvention is a contract problem, and contracts are what banks
// are careful about.
//
// # Versioned by prefix, and that is the forward-compatibility story
//
// Every field a licence carries is a restriction the binary has to understand in
// order to honour it. An unknown field is therefore not something to skip
// politely: a licence that says "and only these three channels" read by a binary
// that has never heard of channel restrictions is a licence being ignored. So
// unknown fields are tolerated within a version -- they can only be additive
// annotations -- and any new *restriction* comes with a new token prefix, which
// older binaries refuse outright rather than under-enforce.
package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Prefix identifies the token format. See the package comment: a new
// restriction gets a new prefix so that a binary too old to enforce it refuses
// the licence instead of ignoring the restriction.
const Prefix = "dslic1"

// signingContext is prepended to the payload before signing, so that a
// signature over some other Ed25519 message this product produces can never be
// replayed as a licence and vice versa.
const signingContext = "dataspace-dlp:license:v1:"

// MaxTokenSize bounds what Parse will look at. A licence is a few hundred bytes;
// anything approaching this is a mistake or an attempt to make verification
// expensive.
const MaxTokenSize = 8 << 10

var (
	ErrMalformed    = errors.New("license: malformed token")
	ErrWrongVersion = errors.New("license: token is a newer format than this build understands")
	ErrBadSignature = errors.New("license: signature does not verify")
	ErrNoPublicKey  = errors.New("license: this build has no vendor public key")
)

// License is what the vendor asserts. Every field is a fact about the agreement,
// not about the running deployment.
type License struct {
	// ID is the vendor's reference. It appears in logs, in the console and in
	// the database so that "which licence is this deployment running" has an
	// answer in a support ticket.
	ID string `json:"id"`

	// Customer is the legal entity, shown in the console. Display only.
	Customer string `json:"customer"`

	// Edition is what was bought. Recorded and displayed; it gates nothing
	// today, see the Features note below.
	Edition string `json:"edition"`

	// Deployment binds this licence to one installation, by the deployment id
	// the server prints on first start. Empty means unbound -- the licence works
	// anywhere, which is what a trial or a customer with several environments
	// gets. Binding is the only thing preventing one licence covering two
	// production deployments, and it costs the customer a licence re-issue if
	// they ever rebuild from scratch, so it is a choice made per agreement
	// rather than a default.
	Deployment string `json:"deployment,omitempty"`

	IssuedAt  time.Time `json:"issued_at"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`

	// MaxDevices is the seat count: enrolled, non-retired devices across every
	// tenant in the deployment. There is no unlimited value on purpose -- an
	// unbounded number in a commercial document is a thing nobody can audit, and
	// a customer who has genuinely bought the whole fleet gets a large number.
	MaxDevices int `json:"max_devices"`

	// Note is free text from the vendor, displayed verbatim to the operator.
	Note string `json:"note,omitempty"`

	// There is deliberately no Features field. Feature tiers are real and will
	// be needed, but a field that is written into every licence and gates
	// nothing is the exact defect this codebase has now removed three times. It
	// arrives with the price list it describes, under a new token prefix.
}

// Status is the licence's standing at a point in time. It is deliberately not a
// boolean: "not yet valid" is an operator who installed next year's licence
// early and needs to be told so, not a forgery.
type Status string

const (
	StatusValid       Status = "valid"
	StatusNotYetValid Status = "not_yet_valid"
	StatusExpired     Status = "expired"
)

// StatusAt reports the licence's standing.
func (l License) StatusAt(now time.Time) Status {
	switch {
	case now.Before(l.NotBefore):
		return StatusNotYetValid
	case now.After(l.ExpiresAt):
		return StatusExpired
	default:
		return StatusValid
	}
}

// Validate checks the document is internally coherent. It runs at issue time so
// an unusable licence is never posted to a customer, and again at parse time so
// that a signed-but-nonsensical document -- a negative seat count, an expiry
// before the start -- is rejected rather than interpreted.
func (l License) Validate() error {
	switch {
	case strings.TrimSpace(l.ID) == "":
		return errors.New("license: id is required")
	case strings.TrimSpace(l.Customer) == "":
		return errors.New("license: customer is required")
	case strings.TrimSpace(l.Edition) == "":
		return errors.New("license: edition is required")
	case l.MaxDevices < 1:
		return errors.New("license: max_devices must be at least 1")
	case l.NotBefore.IsZero() || l.ExpiresAt.IsZero():
		return errors.New("license: not_before and expires_at are required")
	case !l.ExpiresAt.After(l.NotBefore):
		return errors.New("license: expires_at must be after not_before")
	}
	return nil
}

// Sign produces a licence token. Vendor-side: the private key never leaves the
// issuing machine and is not in this repository.
func Sign(priv ed25519.PrivateKey, l License) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("license: bad private key")
	}
	if err := l.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("license: encode: %w", err)
	}
	sig := ed25519.Sign(priv, signedBytes(payload))
	return Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// Parse verifies a token and returns what it says.
//
// The payload is carried base64-encoded and verified as the exact bytes the
// issuer signed. Nothing here re-serializes the document and compares: a
// canonicalisation that disagrees with the issuer's by one space is a licence
// that verifies on the vendor's machine and not on the customer's, and the
// customer is the one who finds out.
func Parse(pub ed25519.PublicKey, token string) (License, error) {
	if len(pub) != ed25519.PublicKeySize {
		return License{}, ErrNoPublicKey
	}
	if len(token) > MaxTokenSize {
		return License{}, fmt.Errorf("%w: longer than %d bytes", ErrMalformed, MaxTokenSize)
	}

	// A licence reaches an operator by email and arrives wrapped, indented, or
	// with a stray newline from the paste. None of that changes what was signed.
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return License{}, ErrMalformed
	}
	if parts[0] != Prefix {
		// Told apart from ordinary junk, because "your licence is for a newer
		// version of the server" and "your licence is corrupt" send an operator
		// to two different places.
		if strings.HasPrefix(parts[0], "dslic") {
			return License{}, fmt.Errorf("%w: %s", ErrWrongVersion, parts[0])
		}
		return License{}, ErrMalformed
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return License{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return License{}, ErrMalformed
	}
	if !ed25519.Verify(pub, signedBytes(payload), sig) {
		return License{}, ErrBadSignature
	}

	var l License
	if err := json.Unmarshal(payload, &l); err != nil {
		return License{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	// A signed document is not automatically a sensible one. Our own issuing
	// tool can be wrong, and a licence for -1 devices should fail here rather
	// than become an interesting arithmetic result at the seat check.
	if err := l.Validate(); err != nil {
		return License{}, err
	}
	return l, nil
}

func signedBytes(payload []byte) []byte {
	b := make([]byte, 0, len(signingContext)+len(payload))
	b = append(b, signingContext...)
	return append(b, payload...)
}

// KeyFingerprint is a short, stable name for a vendor public key, so that "this
// licence was signed by a key this build does not hold" can name both keys. The
// key is public, so this discloses nothing; it is domain-separated anyway, to
// keep it from colliding with any other digest this product prints.
func KeyFingerprint(pub ed25519.PublicKey) string {
	if len(pub) == 0 {
		return "none"
	}
	sum := sha256.Sum256(append([]byte("dataspace-dlp:license-key:v1:"), pub...))
	return hex.EncodeToString(sum[:8])
}

// ParsePublicKey reads a base64 vendor key, in either the standard or the URL
// alphabet, because it travels through build scripts and environment variables
// and both spellings turn up.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrNoPublicKey
	}
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err = enc.DecodeString(s); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("license: public key is not base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("license: public key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(bytes.Clone(raw)), nil
}
