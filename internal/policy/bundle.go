package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrRollback is returned when an offered bundle is older than the one already
// held. Distributed by the agent as well as the server, because the agent is
// where it actually matters.
var ErrRollback = errors.New("policy: bundle version is older than the one in use")

// PolicyDocument is the stored, immutable body of one policy version.
//
// Only the rule itself lives here. Name, enabled, severity, and evaluation
// order stay in the policies table, so toggling a policy off or reordering it
// does not write a new immutable version -- and so the console can show the
// current state without decoding every version document.
type PolicyDocument struct {
	Match      Condition   `json:"match"`
	Action     Action      `json:"action"`
	Exceptions []Exception `json:"exceptions,omitempty"`
	// DeviceControl, when set, is the device-control rule this policy was
	// written as (devicecontrol.go). The server compiles Match and Action from
	// it on every save, so the two can never disagree, and the bundle
	// compiler orders device-control rules among themselves by it.
	DeviceControl *DeviceRule `json:"device_control,omitempty"`

	// ActiveFrom and ActiveUntil schedule the policy (PRD 3.1): compiled
	// into Policy.ActiveFrom and Policy.ActiveUntil, which the endpoint
	// honours on its own clock.
	ActiveFrom  *time.Time `json:"active_from,omitempty"`
	ActiveUntil *time.Time `json:"active_until,omitempty"`
}

// SignedBundle is the distribution unit.
//
// Payload holds the exact bytes that were signed and stored. Verification never
// re-serialises the Bundle: a field reordering, a new optional field, or a
// different Go version's marshalling would silently invalidate every signature
// in the fleet. Sign what you store, store what you signed.
type SignedBundle struct {
	Version   int64  `json:"version"`
	KeyID     string `json:"key_id"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Verify checks the signature and decodes the bundle.
//
// currentVersion is the version the caller already holds; pass 0 on first use.
// A bundle that is not strictly newer is refused, so a captured older bundle
// cannot be replayed at an agent to quietly restore a permissive policy set.
func (sb SignedBundle) Verify(public ed25519.PublicKey, currentVersion int64) (*Bundle, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("policy: pinned key is %d bytes, want %d",
			len(public), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(public, sb.Payload, sb.Signature) {
		return nil, errors.New("policy: bundle signature does not verify")
	}
	if sb.Version <= currentVersion {
		return nil, fmt.Errorf("%w: offered %d, holding %d", ErrRollback, sb.Version, currentVersion)
	}

	var b Bundle
	if err := json.Unmarshal(sb.Payload, &b); err != nil {
		return nil, fmt.Errorf("policy: decode bundle: %w", err)
	}
	// The version is signed inside the payload as well as carried outside it.
	// If they disagree, someone edited the envelope.
	if b.Version != sb.Version {
		return nil, errors.New("policy: bundle version does not match its envelope")
	}
	return &b, nil
}
