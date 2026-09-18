package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"
)

// CAValidity is how long a tenant issuing CA lives. Long enough that rotation
// is a planned event rather than a recurring interruption, short enough that a
// key compromise is not permanent.
const CAValidity = 10 * 365 * 24 * time.Hour

// CA is a tenant's issuing certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  crypto.Signer
}

// NewCA generates a self-signed issuing CA.
//
// ECDSA P-256: smaller certificates on a link that carries them constantly, and
// no RSA key generation pause when a tenant is provisioned.
func NewCA(commonName string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate ca key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Dataspace Security"},
		},
		NotBefore: now.Add(-5 * time.Minute), // absorb modest clock skew
		NotAfter:  now.Add(CAValidity),

		IsCA:                  true,
		BasicConstraintsValid: true,
		// This CA signs leaves and nothing else. A zero-length chain below it
		// means a stolen device certificate cannot be used to mint more.
		MaxPathLen:     0,
		MaxPathLenZero: true,
		KeyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("pki: create ca certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: parse ca certificate: %w", err)
	}
	return &CA{Cert: cert, key: key}, nil
}

// Seal returns the CA certificate in DER and its private key sealed for storage.
func (ca *CA) Seal(ctx context.Context, s Sealer) (certDER, sealedKey []byte, err error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: marshal ca key: %w", err)
	}
	sealedKey, err = s.Seal(ctx, pkcs8)
	if err != nil {
		return nil, nil, err
	}
	return ca.Cert.Raw, sealedKey, nil
}

// LoadCA reconstructs a CA from its stored form.
func LoadCA(ctx context.Context, certDER, sealedKey []byte, s Sealer) (*CA, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("pki: parse stored ca certificate: %w", err)
	}
	pkcs8, err := s.Open(ctx, sealedKey)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("pki: parse stored ca key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pki: stored ca key of type %T cannot sign", key)
	}
	return &CA{Cert: cert, key: signer}, nil
}

// Fingerprint is the SHA-256 of a certificate's DER encoding.
//
// This is how a verified chain is mapped back to a tenant: the trust anchor's
// fingerprint is looked up, so the tenant comes from which key signed the chain
// rather than from anything a client could influence.
func Fingerprint(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

func randomSerial() (*big.Int, error) {
	// 128 bits, per CA/Browser Forum practice: enough that serials are
	// unguessable and collisions are not a concern.
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("pki: serial: %w", err)
	}
	// Serial numbers must be positive; rand.Int can return zero.
	return serial.Add(serial, big.NewInt(1)), nil
}
