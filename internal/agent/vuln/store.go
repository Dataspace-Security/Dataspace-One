package vuln

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/protocol"
)

const fileName = "catalogue.json"

// ErrBadCatalogue means the file is missing, unreadable, or not signed by
// the pinned key. The caller keeps matching nothing rather than trusting it.
var ErrBadCatalogue = errors.New("vuln: catalogue does not verify")

// Store writes a signed catalogue only after the pinned key verifies it.
// A file that does not verify leaves the previous catalogue in place.
func Store(dir string, raw []byte, pub ed25519.PublicKey) error {
	if _, err := openSigned(raw, pub); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, fileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads the last catalogue and verifies it again. A disk a local
// administrator can write to is not trusted because this process wrote it once.
func Load(dir string, pub ed25519.PublicKey) (protocol.VulnCatalogue, error) {
	raw, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		return protocol.VulnCatalogue{}, ErrBadCatalogue
	}
	return openSigned(raw, pub)
}

func openSigned(raw []byte, pub ed25519.PublicKey) (protocol.VulnCatalogue, error) {
	var signed protocol.SignedVulnCatalogue
	if err := json.Unmarshal(raw, &signed); err != nil || len(signed.Payload) == 0 {
		return protocol.VulnCatalogue{}, ErrBadCatalogue
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return protocol.VulnCatalogue{}, ErrBadCatalogue
	}
	if !ed25519.Verify(pub, signed.Payload, sig) {
		return protocol.VulnCatalogue{}, ErrBadCatalogue
	}
	var cat protocol.VulnCatalogue
	if err := json.Unmarshal(signed.Payload, &cat); err != nil {
		return protocol.VulnCatalogue{}, ErrBadCatalogue
	}
	return cat, nil
}

// SignForTest builds the wire document the server builds. Tests use it so
// the agent verifies the same bytes a real signature covers.
func SignForTest(cat protocol.VulnCatalogue, priv ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(cat)
	if err != nil {
		return nil, err
	}
	signed := protocol.SignedVulnCatalogue{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return json.Marshal(signed)
}
