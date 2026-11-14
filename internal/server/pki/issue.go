package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/google/uuid"
)

// DeviceCertValidity is deliberately short. Renewal happens at half life, so a
// certificate that stops being renewed stops working inside a month, and a key
// lifted off a decommissioned laptop has a bounded window.
const DeviceCertValidity = 30 * 24 * time.Hour

// MinRSABits rejects key sizes that are cheap to attack. Agents default to
// ECDSA; RSA is accepted for platforms whose key store cannot do better.
const MinRSABits = 3072

var (
	ErrBadCSR    = errors.New("pki: certificate request is not valid")
	ErrWeakKey   = errors.New("pki: certificate request uses an unacceptable key")
	ErrCAExpired = errors.New("pki: issuing ca is not currently valid")
)

// ParseCSR decodes and validates a DER-encoded PKCS#10 request.
//
// Everything the requester put in the subject is ignored: the caller does not
// get to choose what its certificate says about it. The only thing taken from
// the request is the public key.
func ParseCSR(der []byte) (*x509.CertificateRequest, error) {
	if len(der) == 0 || len(der) > 16*1024 {
		return nil, fmt.Errorf("%w: implausible length %d", ErrBadCSR, len(der))
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadCSR, err)
	}
	// Proves the requester holds the private key for the public key inside.
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: signature does not verify: %v", ErrBadCSR, err)
	}
	if err := checkPublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	return csr, nil
}

func checkPublicKey(pub any) error {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			return fmt.Errorf("%w: unsupported elliptic curve", ErrWeakKey)
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < MinRSABits {
			return fmt.Errorf("%w: rsa key is %d bits, minimum is %d",
				ErrWeakKey, key.N.BitLen(), MinRSABits)
		}
		return nil
	case ed25519.PublicKey:
		return nil
	default:
		return fmt.Errorf("%w: unsupported key type %T", ErrWeakKey, pub)
	}
}

// DeviceIdentity is what a certificate is issued for.
type DeviceIdentity struct {
	TenantID uuid.UUID
	DeviceID uuid.UUID
}

// URI is an informational identity SAN. Nothing authorises against it -- the
// tenant is decided by which CA signed the chain -- but it makes a certificate
// legible in logs and in openssl output.
func (d DeviceIdentity) URI() *url.URL {
	return &url.URL{
		Scheme: "dataspace",
		Host:   d.TenantID.String(),
		Path:   "/device/" + d.DeviceID.String(),
	}
}

// IssuedCert is a freshly signed device certificate.
type IssuedCert struct {
	DER         []byte
	Certificate *x509.Certificate
	Serial      string
	Fingerprint []byte
	NotBefore   time.Time
	NotAfter    time.Time
}

// IssueDeviceCert signs a client certificate for one device.
func (ca *CA) IssueDeviceCert(csr *x509.CertificateRequest, id DeviceIdentity, now time.Time) (*IssuedCert, error) {
	if now.Before(ca.Cert.NotBefore) || now.After(ca.Cert.NotAfter) {
		return nil, ErrCAExpired
	}
	if id.TenantID == uuid.Nil || id.DeviceID == uuid.Nil {
		return nil, errors.New("pki: device identity is incomplete")
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	notAfter := now.Add(DeviceCertValidity)
	// Never outlive the issuer: a chain that expires halfway up fails in
	// confusing ways, and a device would keep presenting a certificate that
	// cannot verify.
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		// Built here, not copied from the request.
		Subject: pkix.Name{
			CommonName:         id.DeviceID.String(),
			OrganizationalUnit: []string{"dataspace-dssone-agent"},
		},
		URIs:      []*url.URL{id.URI()},
		NotBefore: now.Add(-5 * time.Minute),
		NotAfter:  notAfter,

		KeyUsage: x509.KeyUsageDigitalSignature,
		// ClientAuth only. A device certificate must not be usable to stand up
		// something that agents would then trust as the control plane.
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("pki: sign device certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: parse issued certificate: %w", err)
	}

	return &IssuedCert{
		DER:         der,
		Certificate: cert,
		Serial:      serial.String(),
		Fingerprint: Fingerprint(cert),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
	}, nil
}

// ShouldRenew reports whether a certificate has passed half its life.
//
// Renewing at half life means a device has the whole second half to recover
// from an outage before its certificate expires -- so a weekend of downtime is
// an alert, not a fleet-wide re-enrolment.
func ShouldRenew(cert *x509.Certificate, now time.Time) bool {
	total := cert.NotAfter.Sub(cert.NotBefore)
	return now.After(cert.NotBefore.Add(total / 2))
}
