// Package content is the signed detector content pack: what one carries, how it
// is signed, and how a deployment reads it back.
//
// # Why a pack rather than a release
//
// The deployments that need this are the ones that cannot take a release. An
// air-gapped bank installs a version and keeps it for a year or more, while the
// things it is meant to detect keep moving -- a new payments provider, a new
// term on a remittance advice, a new token format. A binary upgrade in that
// environment is a change-management process; a signed data file is a copy.
//
// # What is in the box
//
// Only the data-only half of a detector set: context terms, lookup-table
// entries, and structural pattern detectors. Never a validator. See
// detection.Extension for why that line is where it is.
//
// # Trust
//
// Signed by the vendor with the same Ed25519 key as the licence, under a
// different signing context so that neither document can ever be presented as
// the other. One key with two purposes is a deliberate simplification and the
// honest thing to record about it is that splitting them would be better key
// management: a compromise of the signing key is a compromise of both. It has
// not been worth a second key-distribution problem yet.
//
// Verified twice, and the second time is the interesting one. The control plane
// verifies a pack when it loads it. The *agent* verifies it again, out of the
// policy bundle, against a key compiled into the agent binary -- so a control
// plane that has been taken over cannot change what the endpoints detect.
package content

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Prefix identifies the pack format. Versioned for the same reason the licence
// token is: a pack carrying a kind of content an older binary cannot apply must
// be refused outright, not applied in part. Silently ignoring an unknown field
// here means a deployment believing its detection was updated when it was not.
const Prefix = "dscon1"

const signingContext = "dataspace-dlp:content:v1:"

// MaxTokenSize bounds what Parse will look at. A pack is tens of kilobytes; this
// is loose enough for a large term update and tight enough that a wrong file
// fails immediately.
const MaxTokenSize = 1 << 20

var (
	ErrMalformed    = errors.New("content: malformed pack")
	ErrWrongVersion = errors.New("content: pack is a newer format than this build understands")
	ErrBadSignature = errors.New("content: signature does not verify")
	ErrNoPublicKey  = errors.New("content: this build has no vendor public key")
)

// Pack is a dated, numbered set of detector content.
type Pack struct {
	// Version increases with every pack we publish. A deployment refuses to load
	// one older than the pack it already has: content arrives by hand, by email
	// and on removable media, and "somebody applied last quarter's file" is the
	// obvious way to silently undo an update.
	Version int `json:"version"`

	// Released is when we cut it. Displayed, and the thing an operator checks
	// against "when did we last update detection".
	Released time.Time `json:"released"`

	// Notes is a human summary, shown in the console verbatim.
	Notes string `json:"notes,omitempty"`

	// MinEngine is the lowest engine version that can apply this pack in full.
	// A build older than this refuses the whole pack.
	MinEngine int `json:"min_engine"`

	detection.Extension
}

// Engine is this build's content-engine version. Bumped when the set of things
// an Extension can express grows, so that a pack relying on something new can
// name the floor it needs.
const Engine = 1

// Validate checks a pack is coherent and applicable to this build.
func (p Pack) Validate() error {
	switch {
	case p.Version < 1:
		return errors.New("content: pack version must be at least 1")
	case p.Released.IsZero():
		return errors.New("content: pack has no release date")
	case p.MinEngine < 1:
		return errors.New("content: pack must state a minimum engine version")
	case p.MinEngine > Engine:
		return fmt.Errorf("content: pack needs content engine %d, this build is %d — "+
			"upgrade the server and the agents before applying it", p.MinEngine, Engine)
	case p.Extension.IsEmpty():
		return errors.New("content: pack changes nothing")
	}
	return p.Extension.Validate()
}

// Sign produces a pack token. Vendor-side.
func Sign(priv ed25519.PrivateKey, p Pack) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("content: bad private key")
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("content: encode: %w", err)
	}
	sig := ed25519.Sign(priv, signedBytes(payload))
	return Prefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// Parse verifies a token and returns the pack.
//
// As with the licence, the payload is carried encoded and verified as the exact
// bytes the issuer signed. Nothing re-serializes and compares.
func Parse(pub ed25519.PublicKey, token string) (Pack, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Pack{}, ErrNoPublicKey
	}
	if len(token) > MaxTokenSize {
		return Pack{}, fmt.Errorf("%w: longer than %d bytes", ErrMalformed, MaxTokenSize)
	}
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Pack{}, ErrMalformed
	}
	if parts[0] != Prefix {
		if strings.HasPrefix(parts[0], "dscon") {
			return Pack{}, fmt.Errorf("%w: %s", ErrWrongVersion, parts[0])
		}
		return Pack{}, ErrMalformed
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Pack{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Pack{}, ErrMalformed
	}
	if !ed25519.Verify(pub, signedBytes(payload), sig) {
		return Pack{}, ErrBadSignature
	}

	var p Pack
	if err := json.Unmarshal(payload, &p); err != nil {
		return Pack{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	// Signed is not the same as sensible. A pack generated by a broken tool must
	// fail here rather than build a registry with a detector that matches
	// everything.
	if err := p.Validate(); err != nil {
		return Pack{}, err
	}
	return p, nil
}

// Registry builds the detector set for a pack. A zero Pack is not valid input;
// callers with no pack should use detection.Default.
func (p Pack) Registry() (*detection.Registry, error) {
	return detection.Extend(p.Extension)
}

func signedBytes(payload []byte) []byte {
	b := make([]byte, 0, len(signingContext)+len(payload))
	b = append(b, signingContext...)
	return append(b, payload...)
}
