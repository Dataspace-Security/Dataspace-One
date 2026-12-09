package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/uninstallcode"
)

// Signed agent settings.
//
// What the control plane tells an agent about how to protect itself travels
// signed with the tenant's bundle signing key, the Ed25519 key the agent pinned
// at enrolment. The 2024 AnyDesk and ScreenConnect incidents are the reason it
// is signed rather than merely sent over TLS: whoever can answer for the server
// -- a stolen certificate, a proxy someone controls, a forgotten -insecure --
// must not be able to switch tamper protection off or hand an endpoint an
// uninstall verifier of their choosing.
//
// The signature covers SettingsContext followed by the payload bytes. A policy
// bundle signature covers its payload alone, and every bundle payload begins
// with '{', so a settings signature can never be presented as a bundle's, nor
// the other way round, though the same key makes both.

// SettingsContext prefixes the signed bytes. Versioned with the format.
const SettingsContext = "dssone-agent-settings:v1\n"

// AgentSettings is what the server says about one device.
type AgentSettings struct {
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	// Seq orders settings documents for a tenant. An agent applies a document
	// only if its Seq is greater than the one it holds, so an old document --
	// one that said tamper protection was off -- cannot be replayed.
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	// TamperProtection turns on service hardening, the uninstall code and the
	// refusal of unsigned changes to the pinned fields below.
	TamperProtection bool `json:"tamper_protection"`
	// Uninstall is the verifier for this device's current uninstall code. Nil
	// when tamper protection has never been configured.
	Uninstall *uninstallcode.Verifier `json:"uninstall,omitempty"`
	// Pinned are the local settings that may not change without a new signed
	// document while tamper protection is on: where the agent reports, and
	// whether it blocks. The proxy is deliberately absent -- a laptop moving
	// between networks has to be able to change it locally.
	Pinned PinnedSettings `json:"pinned"`
}

// PinnedSettings are the protected fields of config.json.
type PinnedSettings struct {
	ServerURL string `json:"server_url"`
	Mode      string `json:"mode"`
}

// SignedAgentSettings is a settings document and its signature, exactly as
// signed. The agent stores this verbatim inside config.json.
type SignedAgentSettings struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrSettingsSignature means the document does not verify under the pinned key.
var ErrSettingsSignature = errors.New("protocol: agent settings signature does not verify")

// SettingsSigningBytes is what a settings signature covers.
func SettingsSigningBytes(payload []byte) []byte {
	return append([]byte(SettingsContext), payload...)
}

// SignAgentSettings encodes and signs a settings document with sign, which is
// the tenant signing key's Sign.
func SignAgentSettings(s AgentSettings, sign func([]byte) []byte) (SignedAgentSettings, error) {
	payload, err := json.Marshal(s)
	if err != nil {
		return SignedAgentSettings{}, fmt.Errorf("protocol: encode agent settings: %w", err)
	}
	return SignedAgentSettings{Payload: payload, Signature: sign(SettingsSigningBytes(payload))}, nil
}

// Open verifies the document under the pinned key and checks it names this
// device, then decodes it. Nothing in it may be used before this returns nil.
func (s SignedAgentSettings) Open(pinned ed25519.PublicKey, deviceID string) (AgentSettings, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return AgentSettings{}, ErrSettingsSignature
	}
	if !ed25519.Verify(pinned, SettingsSigningBytes(s.Payload), s.Signature) {
		return AgentSettings{}, ErrSettingsSignature
	}
	var out AgentSettings
	if err := json.Unmarshal(s.Payload, &out); err != nil {
		return AgentSettings{}, fmt.Errorf("protocol: decode agent settings: %w", err)
	}
	// A document signed for another device of the same tenant verifies under
	// the same key; it must still not be accepted here, or one machine's
	// verifier could be planted on another.
	if out.DeviceID == "" || !strings.EqualFold(out.DeviceID, deviceID) {
		return AgentSettings{}, fmt.Errorf("protocol: agent settings are for device %s, not this one", out.DeviceID)
	}
	return out, nil
}

// SettingsState is what an agent reports about the settings it holds, on
// every heartbeat. The server sends a new document only when Seq is behind,
// and records the generation for the console's rotation progress.
type SettingsState struct {
	Seq int64 `json:"seq"`
	// Generation is the uninstall-code generation of the verifier held.
	Generation int `json:"generation,omitempty"`
	// Pinned is what the agent is actually using, which the server signs back
	// as the pinned values. Sent over the authenticated channel only.
	Pinned PinnedSettings `json:"pinned"`
}

// Tamper report kinds an agent files. The same list is the check in 0097.
const (
	// TamperConfigChanged: config.json's pinned fields or its signature were
	// altered on disk.
	TamperConfigChanged = "config_tampered"
	// TamperUninstallRefused: someone tried to uninstall without a valid code.
	TamperUninstallRefused = "uninstall_refused"
	// TamperUninstallAuthorized: uninstalled with a valid code.
	TamperUninstallAuthorized = "uninstall_authorized"
	// TamperServiceChanged: the service's hardening was found removed.
	TamperServiceChanged = "service_tampered"
	// TamperSessionHelper: dssone-session, which watches a person's
	// clipboard on Windows, ended while they were signed in or did not start
	// (ADR 0021). The service restarts it.
	TamperSessionHelper = "session_helper_missing"
)

// TamperReport is one event the agent files at /api/agent/v1/tamper.
type TamperReport struct {
	Kind       string    `json:"kind"`
	Detail     string    `json:"detail,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
	// Generation is the code generation the agent checked against, if any.
	Generation int `json:"generation,omitempty"`
}

// TamperReportKind reports whether k is a kind the server accepts.
func TamperReportKind(k string) bool {
	switch k {
	case TamperConfigChanged, TamperUninstallRefused, TamperUninstallAuthorized, TamperServiceChanged, TamperSessionHelper:
		return true
	}
	return false
}
