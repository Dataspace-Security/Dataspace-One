package protocol

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/nacl/box"
)

// Patch operations added for PRD 10.4, 22, 35 and 41: pre/post-install
// scripts carried in the signed ticket, device commands for Wake-on-LAN,
// diagnostics bundles and disk-encryption key escrow, and the sealed box a
// device uses to send a secret to the server.

// PatchScript is a pre- or post-install script from the workspace's script
// library, carried inside the signed patch ticket so the patch signature
// covers its body: what the approver saw is what the device runs. Only an
// agent that said it accepts new ticket fields (LenientTickets) is sent a
// ticket with one.
type PatchScript struct {
	ScriptID       string `json:"script_id"`
	Version        int    `json:"version"`
	Name           string `json:"name"`
	Shell          string `json:"shell"`
	Tier           string `json:"tier"`
	Body           string `json:"body"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Digest         string `json:"digest"`
}

// Phases of a PatchScriptOutcome.
const (
	PatchScriptPre  = "pre"
	PatchScriptPost = "post"
)

// PatchScriptOutcome is what a pre/post script did, reported with the target.
type PatchScriptOutcome struct {
	Phase    string `json:"phase"`
	ScriptID string `json:"script_id"`
	Version  int    `json:"version"`
	ExitCode int    `json:"exit_code"`
	TimedOut bool   `json:"timed_out,omitempty"`
	// Output is the tail of what it printed, capped by the agent.
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// PatchNIC is one network interface a device reports on its patch sync, for
// Wake-on-LAN: its hardware address and the IPv4 network it is on.
type PatchNIC struct {
	MAC  string `json:"mac"`
	CIDR string `json:"cidr"`
}

// PatchSourceMeasure is a device's measurement of the download sources at
// its site (feature 35): the one it found nearest.
type PatchSourceMeasure struct {
	Source    string `json:"source"` // relay | peer | mirror | vendor | central
	Ref       string `json:"ref,omitempty"`
	LatencyMS int    `json:"latency_ms"`
	Kbps      int    `json:"kbps"`
}

// Download source kinds.
const (
	SourceRelay   = "relay"
	SourcePeer    = "peer"
	SourceMirror  = "mirror"
	SourceVendor  = "vendor"
	SourceCentral = "central"
)

// Device commands.
const (
	// CommandKindWakeOnLAN asks an agent to send magic packets on its own
	// subnet for the listed hardware addresses.
	CommandKindWakeOnLAN = "wake_on_lan"
	// CommandKindPatchDiagnostics asks an agent for a sealed diagnostics
	// bundle (install logs, servicing logs, disk and power state).
	CommandKindPatchDiagnostics = "patch_diagnostics"
	// CommandKindEncryption asks an agent to read and escrow its disk
	// recovery keys, or (Windows) to prepare and turn on BitLocker.
	CommandKindEncryption = "encryption"
)

// WakeOnLANPayload names the machines to wake. The server only ever lists
// hardware addresses its own devices reported, and only for a waker on the
// same network; the agent still checks that Broadcast is the directed
// broadcast of one of its own networks.
type WakeOnLANPayload struct {
	MACs      []string `json:"macs"`
	Broadcast string   `json:"broadcast"`
	Port      int      `json:"port,omitempty"`
}

// WakeOnLANResult is the waker's answer.
type WakeOnLANResult struct {
	Sent int `json:"sent"`
}

// MaxWakeMACs bounds one wake command.
const MaxWakeMACs = 16

// DiagnosticsPayload asks for a bundle sealed to PublicKey.
type DiagnosticsPayload struct {
	RequestID    string `json:"request_id"`
	PublicKey    []byte `json:"public_key"`
	DeploymentID string `json:"deployment_id,omitempty"`
}

// DiagnosticsResult carries the sealed bundle (a gzip tar) and its size
// before sealing.
type DiagnosticsResult struct {
	Sealed []byte `json:"sealed"`
	Size   int    `json:"size"`
}

// MaxDiagnosticsBundle caps the bundle before sealing: the command result
// channel carries at most 512 KB of JSON.
const MaxDiagnosticsBundle = 320 << 10

// Encryption command steps.
const (
	EncryptionEscrow        = "escrow"
	EncryptionEnablePrepare = "enable_prepare"
	EncryptionEnableStart   = "enable_start"
)

// EncryptionPayload is the encryption command.
type EncryptionPayload struct {
	RequestID string `json:"request_id"`
	Step      string `json:"step"`
	// PublicKey is the one-request key secrets are sealed to (escrow and
	// enable_prepare).
	PublicKey []byte `json:"public_key,omitempty"`
	// ProtectorID is the escrowed recovery protector enable_start must find
	// on the volume before it turns encryption on.
	ProtectorID string `json:"protector_id,omitempty"`
}

// EncryptionVolume is one volume's state. Never a secret.
type EncryptionVolume struct {
	Volume     string   `json:"volume"`
	Method     string   `json:"method"` // bitlocker | filevault | luks
	Encrypted  string   `json:"encrypted"`
	Protectors []string `json:"protectors,omitempty"`
	// LUKS: header version and the key slots in use.
	LUKSVersion int   `json:"luks_version,omitempty"`
	KeySlots    []int `json:"key_slots,omitempty"`
	// FileVault: whether a personal recovery key exists.
	HasPersonalKey *bool `json:"has_personal_key,omitempty"`
}

// EncryptionSecret is one escrowed secret, sealed whole.
type EncryptionSecret struct {
	Kind        string `json:"kind"` // bitlocker | filevault
	Volume      string `json:"volume"`
	ProtectorID string `json:"protector_id"`
	Secret      string `json:"secret"`
}

// EncryptionResult is the device's answer. Sealed is a sealed JSON array of
// EncryptionSecret; Volumes is the plain status.
type EncryptionResult struct {
	Platform string             `json:"platform"`
	Volumes  []EncryptionVolume `json:"volumes"`
	Sealed   []byte             `json:"sealed,omitempty"`
	// Note says why nothing was escrowed (FileVault without an MDM escrow,
	// LUKS, no protector).
	Note string `json:"note,omitempty"`
	// Started is set by enable_start once encryption is under way.
	Started bool `json:"started,omitempty"`
}

// --- Sealed box -----------------------------------------------------------

// NewSealKey makes a one-request X25519 key pair.
func NewSealKey() (public, private []byte, err error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pub[:], priv[:], nil
}

// SealTo encrypts msg so only the holder of the private half of public can
// read it (an anonymous NaCl sealed box: X25519, XSalsa20-Poly1305).
func SealTo(public, msg []byte) ([]byte, error) {
	if len(public) != 32 {
		return nil, errors.New("seal: the public key must be 32 bytes")
	}
	var pk [32]byte
	copy(pk[:], public)
	return box.SealAnonymous(nil, msg, &pk, rand.Reader)
}

// OpenSealed reverses SealTo.
func OpenSealed(public, private, sealed []byte) ([]byte, error) {
	if len(public) != 32 || len(private) != 32 {
		return nil, errors.New("seal: keys must be 32 bytes")
	}
	var pk, sk [32]byte
	copy(pk[:], public)
	copy(sk[:], private)
	out, ok := box.OpenAnonymous(nil, sealed, &pk, &sk)
	if !ok {
		return nil, errors.New("seal: the box does not open with this key")
	}
	return out, nil
}

// NormalizeMAC returns a hardware address as lower-case colon-separated
// hex, or "" when it is not a 48-bit address.
func NormalizeMAC(s string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return ""
	}
	return strings.ToLower(hw.String())
}

// DirectedBroadcast is the broadcast address of an IPv4 network.
func DirectedBroadcast(cidr string) (string, error) {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("not an IPv4 network: %q", cidr)
	}
	ones, _ := n.Mask.Size()
	if ones < 8 || ones > 30 {
		return "", fmt.Errorf("network %q is too wide or too narrow to wake through", cidr)
	}
	b := make(net.IP, 4)
	for i := range 4 {
		b[i] = n.IP.To4()[i] | ^n.Mask[i]
	}
	return b.String(), nil
}
