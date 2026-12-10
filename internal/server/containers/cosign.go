package containers

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
)

// Cosign's tag-based signature scheme: the signatures of image digest
// sha256:<hex> live in the same repository under the tag sha256-<hex>.sig,
// as an OCI manifest whose layers are "simple signing" payloads, each with
// its base64 signature in an annotation. Keyless signatures also carry a
// Fulcio certificate and a Rekor bundle.
const (
	cosignSigAnnotation  = "dev.cosignproject.cosign/signature"
	cosignCertAnnotation = "dev.sigstore.cosign/certificate"
	cosignPayloadType    = "application/vnd.dev.cosign.simplesigning.v1+json"
)

// Signature states.
const (
	SigUnsigned = "unsigned" // no signature manifest
	SigVerified = "verified" // a signature verifies under a configured key
	SigInvalid  = "invalid"  // signatures exist; none verifies under a configured key
	SigKeyless  = "keyless"  // only keyless (certificate) signatures; not verified here
	SigUnknown  = "unknown"  // the check could not be made
)

// SignatureResult is one image's signature check.
type SignatureResult struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// KeyID is the fingerprint of the key that verified.
	KeyID string `json:"key_id,omitempty"`
}

// SignatureTag is the cosign signature tag for digest.
func SignatureTag(digest string) string { return strings.Replace(digest, ":", "-", 1) + ".sig" }

// ParsePublicKey reads a PEM ECDSA public key (cosign's default P-256, or
// P-384) and returns it with its fingerprint (SHA-256 of the DER).
func ParsePublicKey(pemText string) (*ecdsa.PublicKey, string, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, "", errors.New("containers: a signing key must be a PEM PUBLIC KEY")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", errors.New("containers: the signing key is not readable")
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, "", errors.New("containers: only ECDSA signing keys are verified")
	}
	sum := sha256.Sum256(block.Bytes)
	return ec, "sha256:" + strings.ToLower(hexs(sum[:])), nil
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}

// VerifySignature looks up repo's cosign signatures for digest and checks
// each against the public keys. A payload must name digest as its
// docker-manifest-digest: a signature copied from another image does not
// count.
func (c *Client) VerifySignature(ctx context.Context, repo, digest string, keysPEM []string) SignatureResult {
	if !ValidDigest(digest) {
		return SignatureResult{State: SigUnknown, Detail: "not a digest"}
	}
	body, _, _, err := c.Manifest(ctx, repo, SignatureTag(digest))
	if errors.Is(err, ErrNotFound) {
		return SignatureResult{State: SigUnsigned}
	}
	if err != nil {
		return SignatureResult{State: SigUnknown, Detail: err.Error()}
	}
	var doc manifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return SignatureResult{State: SigUnknown, Detail: "the signature manifest is not readable"}
	}
	type key struct {
		pub *ecdsa.PublicKey
		id  string
	}
	var keys []key
	for _, k := range keysPEM {
		if pub, id, err := ParsePublicKey(k); err == nil {
			keys = append(keys, key{pub, id})
		}
	}
	sawKeyless, sawSig := false, false
	for i, l := range doc.Layers {
		if i >= 32 {
			break
		}
		sigB64 := l.Annotations[cosignSigAnnotation]
		if sigB64 == "" || !ValidDigest(l.Digest) || l.Size > 1<<20 {
			continue
		}
		sawSig = true
		if l.Annotations[cosignCertAnnotation] != "" {
			sawKeyless = true
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			continue
		}
		rc, err := c.Blob(ctx, repo, l.Digest, 1<<20)
		if err != nil {
			continue
		}
		payload, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			continue
		}
		if PayloadDigest(payload) != digest {
			continue
		}
		sum := sha256.Sum256(payload)
		for _, k := range keys {
			if ecdsa.VerifyASN1(k.pub, sum[:], sig) {
				return SignatureResult{State: SigVerified, KeyID: k.id}
			}
		}
	}
	switch {
	case !sawSig:
		return SignatureResult{State: SigUnsigned, Detail: "the signature manifest holds no signatures"}
	case sawKeyless && len(keys) == 0:
		return SignatureResult{State: SigKeyless, Detail: "keyless (Fulcio/Rekor) signatures are found but not verified by this product; add the signer's public key to verify key-based signatures"}
	case len(keys) == 0:
		return SignatureResult{State: SigInvalid, Detail: "signed, but no signing key is configured to verify it"}
	default:
		return SignatureResult{State: SigInvalid, Detail: "no signature verifies under a configured key"}
	}
}

// PayloadDigest is the image digest a simple-signing payload names, or "".
func PayloadDigest(payload []byte) string {
	var p struct {
		Critical struct {
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
			Type string `json:"type"`
		} `json:"critical"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	return p.Critical.Image.Digest
}
