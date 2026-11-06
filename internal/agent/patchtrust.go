package agent

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/config"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
)

// patchTrust builds what the patch engine verifies signed tickets against: the
// patch signing keys pinned at enrollment (NOT the policy bundle key), this
// device's own tenant and device ids, and the policy cache as the entitlement
// gate (it fails closed). It also reports how many usable keys were pinned so
// the caller can warn when there are none.
func patchTrust(id config.Identity, features patchengine.FeatureGate) (patchengine.Trust, int) {
	keys := make([]ed25519.PublicKey, 0, len(id.PatchSigningKeys))
	for _, k := range id.PatchSigningKeys {
		if len(k) == ed25519.PublicKeySize {
			keys = append(keys, ed25519.PublicKey(k))
		}
	}
	return patchengine.Trust{
		Keys:     keys,
		Features: features,
		TenantID: tenantFromCertPEM(id.CertificatePEM),
		DeviceID: id.DeviceID,
	}, len(keys)
}

// tenantFromCertPEM reads the tenant id out of the device certificate's URI SAN
// (dataspace://<tenant>/device/<device>, set by the issuing CA). The identity
// does not store the tenant separately and the certificate is the credential the
// server itself authenticates, so it is the device's own source of truth.
// Returns "" when it cannot be read; a Trust with no tenant refuses every
// ticket (fail-safe).
func tenantFromCertPEM(certPEM []byte) string {
	for rest := certPEM; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return ""
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		for _, u := range cert.URIs {
			if u.Scheme == "dataspace" && strings.HasPrefix(u.Path, "/device/") && u.Host != "" {
				return u.Host
			}
		}
		return ""
	}
}
