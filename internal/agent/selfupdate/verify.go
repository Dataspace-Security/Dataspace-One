package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// ErrBadOffer is an offer that does not verify. Nothing in it is acted on.
var ErrBadOffer = errors.New("selfupdate: the update offer did not verify")

// Offer is a verified update offer, narrowed to this machine.
type Offer struct {
	Version  string
	Rollback bool
	// Seq is the control plane's sequence number for this offer, signed in
	// the descriptor: the device acts on offers in seq order and drops any
	// it has already passed, so a replayed or out-of-order document cannot
	// roll it backwards.
	Seq int64
	// File is this platform's release file, and SHA256 its hash from the
	// signed descriptor; "" when the release has no file for this platform
	// (or, for a rollback, when the server no longer has it).
	File   string
	SHA256 string
	// Files is every file the signed descriptor lists, with its hash, each
	// checked to be a well-formed SHA-256. An agent installed from a package
	// picks its package from here (agentversion.ChoosePackage) and takes
	// that hash in place of File and SHA256.
	Files map[string]string
}

// VerifyOffer checks an offer's signature under the pinned key and reads
// this platform's file and hash out of the signed descriptor. The unsigned
// fields beside it must agree with what was signed.
func VerifyOffer(u protocol.AgentUpdate, key ed25519.PublicKey, file string) (Offer, error) {
	if len(key) != ed25519.PublicKeySize {
		return Offer{}, fmt.Errorf("%w: no signing key is pinned on this device", ErrBadOffer)
	}
	if !ed25519.Verify(key, u.Descriptor, u.Signature) {
		return Offer{}, fmt.Errorf("%w: bad signature", ErrBadOffer)
	}
	var d protocol.AgentUpdateDescriptor
	if err := json.Unmarshal(u.Descriptor, &d); err != nil {
		return Offer{}, fmt.Errorf("%w: unreadable descriptor", ErrBadOffer)
	}
	if d.Purpose != protocol.AgentUpdatePurpose {
		return Offer{}, fmt.Errorf("%w: the signed document is not an agent update", ErrBadOffer)
	}
	if d.Version != u.Version || d.Rollback != u.Rollback {
		return Offer{}, fmt.Errorf("%w: the offer does not match what was signed", ErrBadOffer)
	}
	if !agentversion.ValidName(d.Version) {
		return Offer{}, fmt.Errorf("%w: version %q is not a usable name", ErrBadOffer, d.Version)
	}
	if d.Seq < 0 {
		return Offer{}, fmt.Errorf("%w: negative sequence %d", ErrBadOffer, d.Seq)
	}
	files := make(map[string]string, len(d.Files))
	for name, s := range d.Files {
		s = strings.ToLower(s)
		if s == "" {
			continue
		}
		if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size {
			if name == file {
				return Offer{}, fmt.Errorf("%w: malformed SHA-256 for %s", ErrBadOffer, file)
			}
			// Another platform's entry: not this machine's to judge, and
			// never used here.
			continue
		}
		files[name] = s
	}
	return Offer{Version: d.Version, Rollback: d.Rollback, Seq: d.Seq, File: file, SHA256: files[file],
		Files: files}, nil
}

// FileSHA256 is the hex SHA-256 of a file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
