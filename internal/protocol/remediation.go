package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// CommandKindRemediate acts on one file a discovery scan found: encrypt it
// where it is, move it to the workspace's secure folder, put it in the
// quarantine vault, delete it, or undo an earlier move or quarantine (PRD 39).
//
// Every one of those changes or removes a person's file, so the command
// carries a grant signed with the tenant's bundle key, which the agent pinned
// at enrolment -- the same trust the quarantine release/delete command has.
// The grant names the device, the file and the action; it expires; and a
// delete grant must carry the id of the change approval a second person
// granted. The agent refuses a delete grant without one even if it verifies:
// the server signs such a grant only after the approval, and the agent does
// not take the server's word for it twice.
const CommandKindRemediate = "remediate"

// Remediation actions the agent performs.
const (
	RemediateEncrypt           = "encrypt"
	RemediateMove              = "move"
	RemediateQuarantine        = "quarantine"
	RemediateDelete            = "delete"
	RemediateRestoreMove       = "restore_move"
	RemediateRestoreQuarantine = "restore_quarantine"
)

// RemediationGrantTTL bounds how long a signed remediation grant stays good:
// long enough for a laptop that is asleep over a weekend to pick it up, short
// enough that a captured command is not a standing licence.
const RemediationGrantTTL = 7 * 24 * time.Hour

// RemediationGrantContext prefixes the signed bytes of a remediation grant,
// so a signature over one document type can never be replayed as another.
const RemediationGrantContext = "dssone-remediation-grant:v1\n"

// RemediationGrant is what the server authorises: one action on one file on
// one device.
type RemediationGrant struct {
	Purpose  string `json:"purpose"`
	DeviceID string `json:"device_id"`
	// ActionID is the server's remediation_actions row; the agent echoes it.
	ActionID string `json:"action_id"`
	Action   string `json:"action"`
	// Path is the file as the scan reported it. For restore_move it is where
	// the file was moved to; RestoreTo is where it goes back.
	Path string `json:"path"`
	// DestDir is the secure folder for a move (and, for restore_move, the
	// folder the file is taken back out of): absolute, chosen by an
	// administrator per operating system.
	DestDir string `json:"dest_dir,omitempty"`
	// RestoreTo is the original path, for restore_move and
	// restore_quarantine (informational for the latter: the vault knows).
	RestoreTo string `json:"restore_to,omitempty"`
	// QuarantineID is the vault entry, for restore_quarantine.
	QuarantineID string `json:"quarantine_id,omitempty"`
	// ApprovalID is the change approval that let a delete go ahead. Required
	// for a delete; refused on Open when empty.
	ApprovalID string    `json:"approval_id,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// SignedRemediationGrant is a grant and its signature, exactly as signed.
type SignedRemediationGrant struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// RemediatePayload is a remediate command's payload.
type RemediatePayload struct {
	Grant SignedRemediationGrant `json:"grant"`
}

// RemediateResult is what the agent answers.
type RemediateResult struct {
	ActionID string `json:"action_id"`
	Action   string `json:"action"`
	// Path is where the file is now: the encrypted copy, the moved file, the
	// restored file. Empty after a delete or a quarantine.
	Path         string `json:"path,omitempty"`
	QuarantineID string `json:"quarantine_id,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
}

// Errors from opening a grant.
var (
	ErrRemediationGrant       = errors.New("protocol: remediation grant signature does not verify")
	ErrRemediationExpired     = errors.New("protocol: remediation grant has expired")
	ErrRemediationNoApproval  = errors.New("protocol: a delete grant must name the approval that allowed it")
	ErrRemediationBadShape    = errors.New("protocol: remediation grant is malformed")
	ErrRemediationWrongDevice = errors.New("protocol: remediation grant is for another device")
)

func validRemediation(g RemediationGrant) error {
	if g.ActionID == "" || len(g.Path) == 0 || len(g.Path) > 4096 {
		return ErrRemediationBadShape
	}
	switch g.Action {
	case RemediateEncrypt, RemediateQuarantine:
	case RemediateDelete:
		if strings.TrimSpace(g.ApprovalID) == "" {
			return ErrRemediationNoApproval
		}
	case RemediateMove:
		if !absAnyOS(g.DestDir) {
			return ErrRemediationBadShape
		}
	case RemediateRestoreMove:
		// DestDir is the secure folder the file is being taken back out of:
		// the agent moves nothing back that is not inside it.
		if g.RestoreTo == "" || len(g.RestoreTo) > 4096 || !absAnyOS(g.DestDir) {
			return ErrRemediationBadShape
		}
	case RemediateRestoreQuarantine:
		if g.QuarantineID == "" {
			return ErrRemediationBadShape
		}
	default:
		return ErrRemediationBadShape
	}
	if g.ExpiresAt.IsZero() || !g.ExpiresAt.After(g.IssuedAt) {
		return ErrRemediationBadShape
	}
	return nil
}

// absAnyOS accepts an absolute path in either the Windows or the POSIX form:
// the server signs for a device whose OS it knows, and the agent checks the
// folder again against its own filesystem.
func absAnyOS(p string) bool {
	if p == "" || len(p) > 512 {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return true
	}
	// C:\... or C:/...
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return filepath.IsAbs(p)
}

// SignRemediationGrant encodes and signs a grant with the tenant key's Sign.
// It refuses what Open would refuse, so the server never queues a command
// the agent is bound to reject -- a delete without an approval in particular.
func SignRemediationGrant(g RemediationGrant, sign func([]byte) []byte) (SignedRemediationGrant, error) {
	g.Purpose = "remediation-grant"
	if err := validRemediation(g); err != nil {
		return SignedRemediationGrant{}, err
	}
	payload, err := json.Marshal(g)
	if err != nil {
		return SignedRemediationGrant{}, err
	}
	return SignedRemediationGrant{Payload: payload, Signature: sign(append([]byte(RemediationGrantContext), payload...))}, nil
}

// Open verifies the grant under the pinned key, that it names this device,
// that it has not expired at now, and that its shape is one the agent acts
// on. Nothing in it may be used before this returns nil.
func (s SignedRemediationGrant) Open(pinned ed25519.PublicKey, deviceID string, now time.Time) (RemediationGrant, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 ||
		!ed25519.Verify(pinned, append([]byte(RemediationGrantContext), s.Payload...), s.Signature) {
		return RemediationGrant{}, ErrRemediationGrant
	}
	var g RemediationGrant
	if err := json.Unmarshal(s.Payload, &g); err != nil || g.Purpose != "remediation-grant" {
		return RemediationGrant{}, ErrRemediationGrant
	}
	if !strings.EqualFold(g.DeviceID, deviceID) {
		return RemediationGrant{}, fmt.Errorf("%w (%s)", ErrRemediationWrongDevice, g.DeviceID)
	}
	if err := validRemediation(g); err != nil {
		return RemediationGrant{}, err
	}
	if now.After(g.ExpiresAt) {
		return RemediationGrant{}, ErrRemediationExpired
	}
	return g, nil
}
