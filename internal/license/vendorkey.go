package license

import (
	"crypto/ed25519"
	"os"
)

// VendorPublicKeyBase64 is stamped at link time by the release build, the same
// way the version and commit are:
//
//	-X github.com/dataspace-security/dssone/internal/license.VendorPublicKeyBase64=<base64>
//
// It is empty in a development build, and empty means no licence can be
// verified at all -- which is the right answer for a binary somebody compiled
// themselves, rather than a quiet fallback to "licensed for everything".
var VendorPublicKeyBase64 = ""

// VendorKeyEnv overrides the compiled-in key.
//
// This exists for our own test deployments and for the integration suite, which
// have to verify licences signed by a throwaway key. It is not a hole in
// anything: see the package comment -- the customer holds the binary, so the
// licence check was never resistant to the customer. Making the override an
// obvious environment variable at least means a support engineer looking at a
// deployment can see that it is in use.
const VendorKeyEnv = "DLP_LICENSE_PUBKEY"

// VendorKey returns the public key this build verifies licences with, and where
// it came from. The source is reported so that startup can log it: a deployment
// running on an overridden key is a fact an operator should be able to see
// without reading the process environment.
func VendorKey() (key ed25519.PublicKey, source string, err error) {
	if s := os.Getenv(VendorKeyEnv); s != "" {
		key, err := ParsePublicKey(s)
		if err != nil {
			return nil, VendorKeyEnv, err
		}
		return key, VendorKeyEnv, nil
	}
	if VendorPublicKeyBase64 == "" {
		return nil, "none", ErrNoPublicKey
	}
	key, err = ParsePublicKey(VendorPublicKeyBase64)
	if err != nil {
		return nil, "build", err
	}
	return key, "build", nil
}
