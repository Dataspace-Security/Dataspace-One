package authenticode

import "crypto/x509"

// PKCS7Signer parses a DER PKCS#7 SignedData with exactly one signer and
// returns the certificate that SignerInfo names, plus every certificate the
// signature carries. It is a STRUCTURAL read only: neither the signature over
// the authenticated attributes, nor the content digest, nor the chain is
// verified. Callers that only have this (the MSIX AppxSignature.p7x check at
// patch intake) must report the result as unverified, never as valid.
func PKCS7Signer(der []byte) (*x509.Certificate, []*x509.Certificate, error) {
	p, err := parseSignedData(der)
	if err != nil {
		return nil, nil, err
	}
	c, err := findCert(p.certs, p.signer.SID)
	if err != nil {
		return nil, p.certs, err
	}
	return c, p.certs, nil
}
