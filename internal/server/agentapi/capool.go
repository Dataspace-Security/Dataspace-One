package agentapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/enrollment"
)

// issuerCacheTTL is how long a built issuer index is reused. Short enough that
// a new tenant enrols promptly, long enough that the index is not rebuilt on
// every handshake of a busy fleet.
const issuerCacheTTL = 2 * time.Minute

// issuerMissRefreshFloor bounds how often a leaf naming an unknown issuer may
// force a rebuild before the TTL. A tenant whose CA was minted on another
// replica would otherwise wait out the whole interval on its first heartbeat;
// the floor keeps a stream of forged certificates from turning that courtesy
// into a database query per handshake.
const issuerMissRefreshFloor = 5 * time.Second

// issuerCache indexes the tenant CAs trusted for client authentication by
// their subject, so a handshake can find the one CA that could have issued a
// presented certificate without the listener naming all of them.
//
// This replaced a single x509.CertPool handed to tls.Config.ClientCAs. That
// pool was correct and did not scale: crypto/tls sends the subject of every CA
// in ClientCAs inside the CertificateRequest, whose certificate_authorities
// field is capped at 65535 bytes by the protocol. At roughly 700 tenant CAs
// the handshake failed for every agent at once with "cryptobyte: pending child
// length 65596 exceeds 2-byte length prefix". The agent never needed the list:
// it has exactly one certificate and presents it regardless.
//
// With the CAs kept here instead, the listener requests a certificate without
// advertising anything (ClientAuth RequestClientCert, ClientCAs nil) and the
// handshake's VerifyPeerCertificate verifies the chain against the one
// tenant's CA whose subject matches the leaf's issuer. The tenant is still
// derived from which CA verified the chain, never from the leaf's contents:
// the issuer name only selects the candidate, and a forged leaf naming a real
// tenant's CA as issuer fails signature verification against it.
type issuerCache struct {
	svc *enrollment.Service

	mu sync.RWMutex
	// bySubject holds every trusted CA under its raw subject DN. A tenant that
	// has rotated its CA has two entries under the same name while the retired
	// one still has unexpired certificates; chain building picks the signer.
	bySubject map[string][]*x509.Certificate
	fetchedAt time.Time
}

func newIssuerCache(svc *enrollment.Service) *issuerCache {
	return &issuerCache{svc: svc}
}

// errNoCandidateCA is the handshake failure for a leaf whose issuer matches no
// trusted tenant CA. It names the issuer in the server log only; the client
// sees a bad_certificate alert.
var errNoCandidateCA = errors.New("agentapi: client certificate issuer matches no tenant CA")

// errChainRejected marks a certificate chain that failed verification: a
// credential failure, as opposed to the server being unable to check.
var errChainRejected = errors.New("agentapi: verify client certificate")

// errIssuersUnavailable means the trusted CA list could not be read and no
// earlier copy is held (a server that just started while the database is
// down). It says nothing about the certificate, so it is not a 401: an agent
// told 401 believes it was revoked and backs off for minutes.
var errIssuersUnavailable = errors.New("agentapi: trusted issuers unavailable")

// verifyRaw is the tls.Config.VerifyPeerCertificate body.
//
// No certificate is accepted: enrollment happens before a device has one and
// the handlers refuse every other route without it. A certificate that does
// not verify against the tenant CA that its issuer names fails the handshake.
func (c *issuerCache) verifyRaw(ctx context.Context, rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return nil
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("agentapi: parse client certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	_, err := c.verify(ctx, certs)
	return err
}

// verifyPeer re-verifies the certificate a completed handshake recorded and
// returns the chain, leaf first and tenant CA last, for Authenticate.
//
// The handshake already ran verifyRaw, so this repeats one signature check per
// request. It is repeated on purpose: VerifyPeerCertificate never runs on a
// resumed session, and ConnectionState carries no verified chain when
// crypto/tls did not build one, so the chain is rebuilt here rather than
// trusting that the connection was verified by this process. It is the same
// in-memory index either way; the database is not consulted.
func (c *issuerCache) verifyPeer(ctx context.Context, state *tls.ConnectionState) ([]*x509.Certificate, error) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil, enrollment.ErrNoClientCert
	}
	return c.verify(ctx, state.PeerCertificates)
}

// verify builds a chain from certs[0] to one trusted tenant CA, as of now.
func (c *issuerCache) verify(ctx context.Context, certs []*x509.Certificate) ([]*x509.Certificate, error) {
	return c.verifyAt(ctx, certs, time.Time{})
}

// verifyAsIssued verifies the chain as of a moment inside the leaf's validity
// window, ignoring that the leaf has since expired. It exists for certificate
// recovery only: the question there is whether this server's CA signed this
// certificate, and whether it may still be recovered is decided by the caller
// from the recorded certificate and the recovery window. Using it anywhere that
// authenticates a request would accept expired credentials.
func (c *issuerCache) verifyAsIssued(ctx context.Context, certs []*x509.Certificate) ([]*x509.Certificate, error) {
	return c.verifyAt(ctx, certs, certs[0].NotAfter.Add(-time.Second))
}

// verifyAt is verify with the clock chosen; the zero time means now.
func (c *issuerCache) verifyAt(ctx context.Context, certs []*x509.Certificate, at time.Time) ([]*x509.Certificate, error) {
	leaf := certs[0]
	candidates, err := c.candidates(ctx, leaf)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: %q", errNoCandidateCA, leaf.Issuer.String())
	}
	// Roots is always set, so there is no fallback to the host's system
	// store: a nil Roots would let any publicly trusted CA vouch for an agent,
	// which is the same hazard a nil ClientCAs used to be.
	roots := x509.NewCertPool()
	for _, ca := range candidates {
		roots.AddCert(ca)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime:   at,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errChainRejected, err)
	}
	return chains[0], nil
}

// candidates returns the trusted CAs whose subject is the leaf's issuer,
// refreshing the index first if it has aged out, and once more -- subject to
// the floor -- if the issuer is unknown to a current index. It fails with
// errIssuersUnavailable only when no index has ever been built.
func (c *issuerCache) candidates(ctx context.Context, leaf *x509.Certificate) ([]*x509.Certificate, error) {
	key := string(leaf.RawIssuer)

	c.mu.RLock()
	index, at := c.bySubject, c.fetchedAt
	c.mu.RUnlock()

	var err error
	if index == nil || time.Since(at) >= issuerCacheTTL {
		index, at, err = c.refresh(ctx)
		if err != nil {
			return nil, err
		}
	}
	if cas := index[key]; len(cas) > 0 {
		return cas, nil
	}
	if time.Since(at) >= issuerMissRefreshFloor {
		if index, _, err = c.refresh(ctx); err != nil {
			return nil, err
		}
	}
	return index[key], nil
}

// refresh rebuilds the index from the database and returns it with its age.
//
// On a rebuild failure the previous index is served rather than an empty one.
// An empty index fails every handshake, so a brief database problem would
// disconnect an entire fleet -- and reconnect it all at once afterwards.
// Serving a stale index is not a security relaxation: it only decides which
// chains verify, and authorisation still requires a live, unrevoked
// certificate row, which is checked against the database on every request.
//
// With no previous index to serve, a rebuild failure is errIssuersUnavailable:
// the caller cannot tell a good certificate from a bad one, and says so.
func (c *issuerCache) refresh(ctx context.Context) (map[string][]*x509.Certificate, time.Time, error) {
	cas, err := c.svc.TrustedCACerts(ctx)
	if err != nil {
		c.mu.RLock()
		defer c.mu.RUnlock()
		if c.bySubject != nil {
			return c.bySubject, c.fetchedAt, nil
		}
		return nil, time.Time{}, fmt.Errorf("%w: %w", errIssuersUnavailable, err)
	}

	fresh := make(map[string][]*x509.Certificate, len(cas))
	for _, ca := range cas {
		key := string(ca.RawSubject)
		fresh[key] = append(fresh[key], ca)
	}
	now := time.Now()

	c.mu.Lock()
	c.bySubject, c.fetchedAt = fresh, now
	c.mu.Unlock()
	return fresh, now, nil
}

func (c *issuerCache) invalidate() {
	c.mu.Lock()
	c.fetchedAt = time.Time{}
	c.mu.Unlock()
}
