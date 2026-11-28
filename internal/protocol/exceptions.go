package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Signed exception grants.
//
// An approved exception loosens enforcement on one device, so it does not
// travel in the group's policy bundle (which may only carry what applies to
// every device in the group, and whose overrides may only tighten) and it is
// not believed merely because it arrived over TLS. The control plane signs a
// per-device document with the tenant's bundle signing key -- the Ed25519 key
// the agent pinned at enrolment, the same key that signs bundles and agent
// settings -- and the agent fetches it at ExceptionsPath on its own schedule
// and as soon as its approval poll sees an exception decided.
//
// The signature covers ExceptionsContext followed by the payload bytes, so it
// can never be presented as a bundle's (whose payload begins with '{') or as
// an agent settings document's (whose context differs), though one key makes
// all three.
//
// Why per-device delivery rather than re-signing the bundles each scope
// serves: a grant names one device, and a bundle is compiled for a group, so
// carrying grants there would publish every device's exceptions to the whole
// group, and every approval or revocation would re-sign and re-download a
// bundle of up to 5 MB for every device in the scope. The cost of this choice
// is one more small poll per device; see internal/agent/exceptions.go.

// ExceptionsPath is where an agent fetches its exceptions document.
const ExceptionsPath = "/api/agent/v1/exceptions"

// ExceptionsContext prefixes the signed bytes. Versioned with the format.
const ExceptionsContext = "dssone-exception-grants:v1\n"

// ExceptionGrants is what the server says about one device's exceptions.
type ExceptionGrants struct {
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	// Seq orders documents for a device: it moves on every approval, decline,
	// revocation and code. An agent applies a document only if its Seq is at
	// least the one it holds, so an older document -- one that still listed a
	// grant since revoked -- cannot be replayed at it.
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// Grants are the exceptions in force on this device now.
	Grants []ExceptionGrant `json:"grants"`
	// Decisions are this device's exception requests decided recently, so
	// the person who asked is told the outcome on their next page.
	Decisions []ExceptionDecision `json:"decisions,omitempty"`
	// RevokedCodes are offline codes for this device withdrawn before they
	// expired. The agent stops honouring them, and refuses them if typed.
	RevokedCodes []RevokedCode `json:"revoked_codes,omitempty"`
	// CodeKey is this device's offline-code key (internal/exceptioncode):
	// what it verifies a code an administrator reads out against. Specific to
	// this device; useless on any other.
	CodeKey []byte `json:"code_key,omitempty"`
}

// ExceptionGrant is one approved exception.
type ExceptionGrant struct {
	ID         string `json:"id"`
	ApprovalID string `json:"approval_id,omitempty"`
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name,omitempty"`
	// Users limits the grant to the person who asked, when the request named
	// one. Empty means anyone on the device.
	Users []string `json:"users,omitempty"`
	// Domains narrows the grant to the destination asked about. Empty means
	// any destination.
	Domains []string `json:"domains,omitempty"`
	// Channels narrows the grant to the channel the request was filed from
	// (a single-use grant always carries it). Empty means any channel. An
	// older agent ignores it, and then treats a single-use grant as the
	// time box it already did.
	Channels []string `json:"channels,omitempty"`
	// Operations narrows a single-use grant to the operation the request was
	// filed for (an upload, not a paste on the same channel). Empty means
	// any operation; an older agent ignores it, as it does Channels.
	Operations []string  `json:"operations,omitempty"`
	Expires    time.Time `json:"expires"`
	// Once is a single-use grant ("Approve once"): the device honours it for
	// the first operation it waives and that goes ahead, and not again,
	// within Expires.
	Once bool `json:"once,omitempty"`
}

// ExceptionDecision is the outcome of one exception request, for the notice.
type ExceptionDecision struct {
	ApprovalID string     `json:"approval_id"`
	Status     string     `json:"status"` // ApprovalStatusApproved or ApprovalStatusDenied
	PolicyName string     `json:"policy_name,omitempty"`
	Note       string     `json:"note,omitempty"`
	Expires    *time.Time `json:"expires,omitempty"`
	DecidedAt  time.Time  `json:"decided_at"`
}

// RevokedCode identifies an offline code by its sequence number and expiry
// (exceptioncode.CodeKey).
type RevokedCode struct {
	Seq     int       `json:"seq"`
	Expires time.Time `json:"expires"`
}

// SignedExceptionGrants is a document and its signature, exactly as signed.
type SignedExceptionGrants struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrExceptionsSignature means the document does not verify under the pinned key.
var ErrExceptionsSignature = errors.New("protocol: exceptions document signature does not verify")

// ExceptionsSigningBytes is what an exceptions signature covers.
func ExceptionsSigningBytes(payload []byte) []byte {
	return append([]byte(ExceptionsContext), payload...)
}

// SignExceptionGrants encodes and signs a document with sign, the tenant
// signing key's Sign.
func SignExceptionGrants(g ExceptionGrants, sign func([]byte) []byte) (SignedExceptionGrants, error) {
	payload, err := json.Marshal(g)
	if err != nil {
		return SignedExceptionGrants{}, fmt.Errorf("protocol: encode exceptions: %w", err)
	}
	return SignedExceptionGrants{Payload: payload, Signature: sign(ExceptionsSigningBytes(payload))}, nil
}

// Open verifies the document under the pinned key and checks it names this
// device, then decodes it. Nothing in it may be used before this returns nil.
func (s SignedExceptionGrants) Open(pinned ed25519.PublicKey, deviceID string) (ExceptionGrants, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return ExceptionGrants{}, ErrExceptionsSignature
	}
	if !ed25519.Verify(pinned, ExceptionsSigningBytes(s.Payload), s.Signature) {
		return ExceptionGrants{}, ErrExceptionsSignature
	}
	var out ExceptionGrants
	if err := json.Unmarshal(s.Payload, &out); err != nil {
		return ExceptionGrants{}, fmt.Errorf("protocol: decode exceptions: %w", err)
	}
	// Another device's document verifies under the same tenant key; it must
	// still not be accepted here, or one machine's exceptions -- and its code
	// key -- could be planted on another.
	if out.DeviceID == "" || !strings.EqualFold(out.DeviceID, deviceID) {
		return ExceptionGrants{}, fmt.Errorf("protocol: exceptions document is for device %s, not this one", out.DeviceID)
	}
	return out, nil
}
