package client

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// Checking a renewed credential before anything is allowed to depend on it.
//
// # The failure this prevents
//
// Certificate renewal replaces the only credential the agent has. It happens
// unattended, at half the certificate's life, on every endpoint in the fleet,
// and the agent has no second way in: renewal itself is an mTLS call, so an
// agent holding a credential that does not work cannot ask for a working one.
// The one exception is a certificate that has merely expired -- see
// RecoverCertificate -- which the old key can still vouch for. For any other
// bad credential, recovery is a person at the machine re-enrolling it by hand.
//
// The original code built an identity out of whatever the response contained --
// without parsing the certificate, without checking it against the key it had
// just generated, without checking it chained to anything -- and the caller
// wrote that to disk over the working credential before the first thing that
// would have noticed. A response carrying a certificate for a different key
// (a bug, a race between two renewals in flight, a response mixed up under
// load) therefore destroyed a working endpoint. The running process survived on
// its in-memory client and the machine was disconnected at the next reboot,
// which is the worst possible delay: long enough that nobody connects the two
// events.
//
// The rule this file enforces is narrow and worth stating plainly: a credential
// is not written to disk until it has been shown to work.

// ErrRenewalRejected means the server's answer did not survive checking. The
// caller keeps the credential it has.
var ErrRenewalRejected = errors.New("client: renewed certificate rejected")

// verifyRenewal checks a renewed identity against the key the agent generated
// and the authority it already trusts.
//
// Returns the CA the agent should keep. Normally that is the one it had; a
// tenant CA does rotate, and when it does the response carries the new one.
func verifyRenewal(current, renewed config.Identity, key *ecdsa.PrivateKey) ([]byte, error) {
	leaf, err := parseOnePEM(renewed.CertificatePEM, "renewed certificate")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRenewalRejected, err)
	}

	// The certificate has to be for the key we just made.
	//
	// This is the check whose absence was the whole defect. tls.X509KeyPair
	// catches it too, but it runs later -- and in the original ordering, later
	// meant after the working credential had already been overwritten.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return nil, fmt.Errorf("%w: it is for a different key", ErrRenewalRejected)
	}

	// An expired or not-yet-valid certificate is a clock problem somewhere, and
	// installing one guarantees the next handshake fails.
	now := time.Now()
	switch {
	case now.Before(leaf.NotBefore):
		return nil, fmt.Errorf("%w: it is not valid until %s",
			ErrRenewalRejected, leaf.NotBefore.Format(time.RFC3339))
	case now.After(leaf.NotAfter):
		return nil, fmt.Errorf("%w: it expired at %s",
			ErrRenewalRejected, leaf.NotAfter.Format(time.RFC3339))
	}

	// It must chain to a certificate authority. Which one is the next question.
	ca := renewed.CAPEM
	if len(ca) == 0 {
		// A server that did not re-send the chain is not an error: the agent
		// pinned one at enrollment and that is what it should still be using.
		ca = current.CAPEM
	}
	if len(ca) == 0 {
		// Nothing to check against. Older agents enrolled before the CA was
		// persisted are in this position, and refusing to renew them would
		// strand exactly the fleet least able to recover.
		return nil, nil
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%w: the certificate authority is unreadable", ErrRenewalRejected)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: pool,
		// The device certificate is a client credential, which is what the
		// server will check it as.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("%w: it does not chain to the issuing authority: %v",
			ErrRenewalRejected, err)
	}

	return ca, nil
}

// CertificateExpired reports whether the identity's certificate has expired by
// this machine's clock. An agent that finds it so cannot renew in the ordinary
// way and asks to recover instead. A certificate it cannot read counts as not
// expired: that is a different fault, and recovery would only mask it.
func CertificateExpired(id config.Identity, now time.Time) bool {
	leaf, err := parseOnePEM(id.CertificatePEM, "certificate")
	return err == nil && now.After(leaf.NotAfter)
}

// CARotated reports whether a renewal changed the issuing authority.
//
// Worth surfacing rather than swallowing. A tenant CA does rotate -- they carry
// an expiry like anything else -- and there is no root above it, so the agent
// cannot tell a legitimate rotation from a hostile one by cryptography alone.
// What it can do is say so: the transport was mTLS to a server it authenticated,
// the bundle signing key is separately pinned and deliberately never re-pinned
// by a renewal, and a re-pin that nobody expected is something an operator
// should find in a log rather than never learn about.
func CARotated(current, renewed config.Identity) bool {
	return len(renewed.CAPEM) > 0 && len(current.CAPEM) > 0 &&
		string(renewed.CAPEM) != string(current.CAPEM)
}

func parseOnePEM(raw []byte, what string) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", what)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return cert, nil
}
