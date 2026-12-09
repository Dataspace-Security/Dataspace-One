package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CommandKindQuarantine releases or deletes a file in an endpoint's
// quarantine vault. The payload carries a grant signed with the tenant's
// bundle key, which the agent pinned at enrolment: an agent acts on no
// quarantine command it cannot verify, whatever reached its command queue.
const CommandKindQuarantine = "quarantine"

// Quarantine actions.
const (
	QuarantineRelease = "release" // put the file back where it was
	QuarantineDelete  = "delete"  // destroy it
)

// QuarantinePayload is a quarantine command's payload.
type QuarantinePayload struct {
	Grant SignedQuarantineGrant `json:"grant"`
}

// QuarantineGrantContext prefixes the signed bytes of a quarantine grant.
const QuarantineGrantContext = "dssone-quarantine-grant:v1\n"

// QuarantineGrant is what the server authorises: one action on one vault
// entry on one device.
type QuarantineGrant struct {
	Purpose      string    `json:"purpose"`
	DeviceID     string    `json:"device_id"`
	QuarantineID string    `json:"quarantine_id"`
	Action       string    `json:"action"`
	IssuedAt     time.Time `json:"issued_at"`
}

// SignedQuarantineGrant is a grant and its signature, exactly as signed.
type SignedQuarantineGrant struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrQuarantineGrant is a grant that does not verify.
var ErrQuarantineGrant = errors.New("protocol: quarantine grant signature does not verify")

// SignQuarantineGrant encodes and signs a grant with the tenant key's Sign.
func SignQuarantineGrant(g QuarantineGrant, sign func([]byte) []byte) (SignedQuarantineGrant, error) {
	g.Purpose = "quarantine-grant"
	if g.Action != QuarantineRelease && g.Action != QuarantineDelete {
		return SignedQuarantineGrant{}, fmt.Errorf("protocol: quarantine action %q", g.Action)
	}
	payload, err := json.Marshal(g)
	if err != nil {
		return SignedQuarantineGrant{}, err
	}
	return SignedQuarantineGrant{Payload: payload, Signature: sign(append([]byte(QuarantineGrantContext), payload...))}, nil
}

// Open verifies the grant under the pinned key and that it names this
// device. Nothing in it may be used before this returns nil.
func (s SignedQuarantineGrant) Open(pinned ed25519.PublicKey, deviceID string) (QuarantineGrant, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 ||
		!ed25519.Verify(pinned, append([]byte(QuarantineGrantContext), s.Payload...), s.Signature) {
		return QuarantineGrant{}, ErrQuarantineGrant
	}
	var g QuarantineGrant
	if err := json.Unmarshal(s.Payload, &g); err != nil || g.Purpose != "quarantine-grant" {
		return QuarantineGrant{}, ErrQuarantineGrant
	}
	if !strings.EqualFold(g.DeviceID, deviceID) {
		return QuarantineGrant{}, fmt.Errorf("protocol: quarantine grant is for device %s, not this one", g.DeviceID)
	}
	if g.Action != QuarantineRelease && g.Action != QuarantineDelete {
		return QuarantineGrant{}, ErrQuarantineGrant
	}
	return g, nil
}
