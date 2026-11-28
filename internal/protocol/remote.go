package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Remote connect: a technician helping a person at a device, with that
// person's consent (docs/deploy/remote-connect.md).
//
// The control plane never carries the screen. It brokers a WebRTC
// connection between the technician's browser and a helper process running
// in the person's own desktop session, and it records who asked, why, what
// the person answered and how long it lasted.
//
// # The session grant
//
// A remote session reaches the device as a CommandKindRemoteSession command
// whose payload is a SignedRemoteGrant: a document signed with the tenant's
// bundle signing key, the Ed25519 key the agent pinned at enrolment, exactly
// as the exceptions document is (exceptions.go). The signature covers
// RemoteGrantContext followed by the payload bytes, so a grant can never be
// presented as a bundle, a settings document or an exceptions document,
// though one key signs all four.
//
// The grant names the technician and the reason the person is shown, the
// capabilities the technician may ask for, and the SHA-256 of a per-session
// grant token. The token itself is handed to the technician's browser once,
// when the session is created, and is never stored, logged or sent to the
// device: the browser presents it over the WebRTC data channel, and the
// helper compares its hash with the one in the grant before it sends a single
// frame or accepts a single input event. Holding the signalling channel is
// therefore not enough to see the screen; the peer must also hold the token
// the control plane gave the technician who asked.
//
// Nothing secret is in a grant. It may be stored in the command queue.

// CommandKindRemoteSession asks the agent to offer a remote session to the
// person at the device. Payload: SignedRemoteGrant.
const CommandKindRemoteSession = "remote_session"

// RemoteGrantContext prefixes the signed bytes. Versioned with the format.
const RemoteGrantContext = "dssone-remote-grant:v1\n"

// Remote capabilities. View is always part of a session; the others are each
// a separate permission (remote.control, remote.files, remote.shell) and a
// separate grant by the person at the device.
const (
	RemoteCapView    = "view"
	RemoteCapControl = "control"
	RemoteCapFiles   = "files"
	RemoteCapShell   = "shell"
)

// RemoteCapabilities lists every capability, in display order.
var RemoteCapabilities = []string{RemoteCapView, RemoteCapControl, RemoteCapFiles, RemoteCapShell}

// Remote session states. The machine is
//
//	requested -> prompted -> accepted | denied | timed_out
//	accepted  -> active -> ended
//
// plus ended from any live state (the technician cancels, the person
// disconnects, the device goes away) and timed_out from requested (the device
// never put the question to anyone). An unattended session goes from
// requested straight to accepted.
const (
	RemoteStateRequested = "requested"
	RemoteStatePrompted  = "prompted"
	RemoteStateAccepted  = "accepted"
	RemoteStateDenied    = "denied"
	RemoteStateTimedOut  = "timed_out"
	RemoteStateActive    = "active"
	RemoteStateEnded     = "ended"
)

// RemoteConsentTimeout is how long the person has to answer. No answer is a
// refusal.
const RemoteConsentTimeout = 60 * time.Second

// RemoteGrant is what the control plane says about one session.
type RemoteGrant struct {
	SessionID string `json:"session_id"`
	TenantID  string `json:"tenant_id"`
	DeviceID  string `json:"device_id"`
	// Technician is who is asking, as the person at the device is shown it.
	Technician RemoteTechnician `json:"technician"`
	// Reason is what the technician typed; Ticket an incident or ticket id.
	// At least one is set.
	Reason string `json:"reason,omitempty"`
	Ticket string `json:"ticket,omitempty"`
	// Capabilities are what the technician may ask for in this session. View
	// is always among them. Control, files and shell are each still the
	// person's to grant during the session; this list only bounds what may
	// be asked.
	Capabilities []string `json:"capabilities"`
	// Unattended is set only for a device tagged server or kiosk, in a
	// workspace that allows unattended access, after a second person approved
	// this session. The banner and frame are still shown.
	Unattended bool `json:"unattended,omitempty"`
	// Recorded tells the person the session will be recorded, and for how
	// long the recording is kept. Off unless the workspace turned it on.
	Recorded           bool `json:"recorded,omitempty"`
	RecordingRetention int  `json:"recording_retention_days,omitempty"`
	// TokenSHA256 is the hash of the grant token the technician's browser
	// must present on the data channel.
	TokenSHA256 []byte    `json:"token_sha256"`
	IssuedAt    time.Time `json:"issued_at"`
	// PromptBy is when the device must have put the question to the person;
	// a grant that arrives later is refused without asking.
	PromptBy time.Time `json:"prompt_by"`
	// ExpiresAt bounds the whole session.
	ExpiresAt time.Time `json:"expires_at"`
}

// RemoteTechnician is the verified technician card.
type RemoteTechnician struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Organisation string `json:"organisation"`
	Initials     string `json:"initials"`
}

// Has reports whether the grant allows a capability.
func (g RemoteGrant) Has(capability string) bool {
	for _, c := range g.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

// SignedRemoteGrant is a grant and its signature, exactly as signed.
type SignedRemoteGrant struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrRemoteGrantSignature means the grant does not verify under the pinned key.
var ErrRemoteGrantSignature = errors.New("protocol: remote grant signature does not verify")

// RemoteGrantSigningBytes is what a grant signature covers.
func RemoteGrantSigningBytes(payload []byte) []byte {
	return append([]byte(RemoteGrantContext), payload...)
}

// SignRemoteGrant encodes and signs a grant with sign, the tenant signing
// key's Sign.
func SignRemoteGrant(g RemoteGrant, sign func([]byte) []byte) (SignedRemoteGrant, error) {
	payload, err := json.Marshal(g)
	if err != nil {
		return SignedRemoteGrant{}, fmt.Errorf("protocol: encode remote grant: %w", err)
	}
	return SignedRemoteGrant{Payload: payload, Signature: sign(RemoteGrantSigningBytes(payload))}, nil
}

// Open verifies the grant under the pinned key, checks it names this device
// and has not expired, and decodes it. Nothing in it may be used before this
// returns nil.
func (s SignedRemoteGrant) Open(pinned ed25519.PublicKey, deviceID string, now time.Time) (RemoteGrant, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return RemoteGrant{}, ErrRemoteGrantSignature
	}
	if !ed25519.Verify(pinned, RemoteGrantSigningBytes(s.Payload), s.Signature) {
		return RemoteGrant{}, ErrRemoteGrantSignature
	}
	var g RemoteGrant
	if err := json.Unmarshal(s.Payload, &g); err != nil {
		return RemoteGrant{}, fmt.Errorf("protocol: decode remote grant: %w", err)
	}
	// Another device's grant verifies under the same tenant key; it must not
	// open a session here.
	if g.DeviceID == "" || !strings.EqualFold(g.DeviceID, deviceID) {
		return RemoteGrant{}, fmt.Errorf("protocol: remote grant is for device %s, not this one", g.DeviceID)
	}
	if g.SessionID == "" || len(g.TokenSHA256) != 32 {
		return RemoteGrant{}, errors.New("protocol: remote grant is incomplete")
	}
	if !g.Has(RemoteCapView) {
		return RemoteGrant{}, errors.New("protocol: remote grant does not include view")
	}
	if !now.Before(g.ExpiresAt) {
		return RemoteGrant{}, errors.New("protocol: remote grant has expired")
	}
	if g.Reason == "" && g.Ticket == "" {
		return RemoteGrant{}, errors.New("protocol: remote grant gives no reason")
	}
	return g, nil
}

// --- Agent listener --------------------------------------------------------

// Agent-listener paths for one session. {id} is the session id; the device
// comes from the client certificate, never the path.
const (
	RemoteStatePath  = "/api/agent/v1/remote/{id}/state"
	RemoteSignalPath = "/api/agent/v1/remote/{id}/signal"
	RemoteICEPath    = "/api/agent/v1/remote/{id}/ice"
)

// RemotePath fills a session id into one of the paths above.
func RemotePath(pattern, sessionID string) string {
	return strings.Replace(pattern, "{id}", sessionID, 1)
}

// RemoteStateReport is what the device says happened. The states a device
// may report are prompted, accepted, denied, timed_out, active and ended.
type RemoteStateReport struct {
	State string `json:"state"`
	// Reason is a short machine-readable note for ended: "user_disconnected",
	// "technician_left", "peer_failed", "no_desktop_session", "bad_token",
	// "expired", "helper_exited".
	Reason string `json:"reason,omitempty"`
	// LocalUser is the desktop account that answered the prompt or holds the
	// session, as the kernel identified its helper process.
	LocalUser string `json:"local_user,omitempty"`
	// Granted is a capability the person granted (or, with Revoked, took
	// back) during the session.
	Granted string `json:"granted,omitempty"`
	Revoked string `json:"revoked,omitempty"`
	// Used names capabilities exercised since the last report.
	Used []string `json:"used,omitempty"`
	// Actions are one-off things the technician did through the control
	// capability since the last report (gaps-p8, GB8): Ctrl+Alt+Del and
	// clipboard pastes. The device reports them, so the audit log records
	// what reached the desktop rather than what the console says it sent.
	Actions []RemoteAction `json:"actions,omitempty"`
}

// RemoteAction is one control action applied on the device. A paste records
// how many characters were typed, never the text.
type RemoteAction struct {
	Kind  string `json:"kind"`
	Chars int    `json:"chars,omitempty"`
}

// Remote control actions.
const (
	RemoteActionSecureAttention = "secure_attention"
	RemoteActionPaste           = "paste"
)

// RemotePasteMax is the most characters one paste may type.
const RemotePasteMax = 2000

// RemoteStateAnswer is the control plane's view after a report.
type RemoteStateAnswer struct {
	State string `json:"state"`
}

// Signal kinds. SDP is exchanged whole (no trickle): each side gathers its
// candidates before it sends, which costs a second or two of setup and
// removes a message kind.
const (
	RemoteSignalOffer  = "offer"
	RemoteSignalAnswer = "answer"
	RemoteSignalBye    = "bye"
)

// RemoteSignal is one signalling message. Body is the SDP; it carries ICE
// credentials and DTLS fingerprints, so it is never logged, never written
// to the audit log, and deleted from the control plane as soon as the other
// side has read it and in any case when the session ends.
type RemoteSignal struct {
	Seq  int64  `json:"seq"`
	Kind string `json:"kind"`
	Body string `json:"body,omitempty"`
}

// RemoteSignalBatch answers a signal poll. State lets the device notice the
// technician ended the session without a separate call.
type RemoteSignalBatch struct {
	Signals []RemoteSignal `json:"signals"`
	State   string         `json:"state"`
}

// RemoteICEServer is one STUN or TURN server, in the shape RTCIceServer takes.
type RemoteICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// RemoteICEConfig is the ICE configuration for one side of one session. The
// TURN credential in it is short-lived and minted on request; it is never
// stored.
type RemoteICEConfig struct {
	Servers   []RemoteICEServer `json:"ice_servers"`
	ExpiresAt time.Time         `json:"expires_at"`
}
