package agentapi

import (
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/enrollment"
)

// A certificate the server rejects is a 401; a server that cannot check is
// not. An agent told 401 believes it was revoked and waits a quarter of an
// hour, so a database blip must not look like one (a device went silent for
// 15 minutes after a restart that met a database failover).
func TestCredentialFailureTellsRejectionFromOutage(t *testing.T) {
	rejected := []error{
		enrollment.ErrNoClientCert,
		enrollment.ErrUnknownCA,
		enrollment.ErrCertNotRecorded,
		enrollment.ErrCertRevoked,
		fmt.Errorf("%w: %q", errNoCandidateCA, "CN=x"),
		fmt.Errorf("%w: %w", errChainRejected, x509.UnknownAuthorityError{}),
	}
	for _, err := range rejected {
		if !credentialFailure(err) {
			t.Errorf("%v: want a credential failure (401)", err)
		}
	}
	outages := []error{
		errors.New("failed to connect to `user=dlp_app database=dlp`"),
		errors.New("ERROR: cannot execute UPDATE in a read-only transaction (SQLSTATE 25006)"),
		fmt.Errorf("%w: %w", errIssuersUnavailable, errors.New("connection refused")),
	}
	for _, err := range outages {
		if credentialFailure(err) {
			t.Errorf("%v: want an outage (503), not a 401", err)
		}
	}
}
