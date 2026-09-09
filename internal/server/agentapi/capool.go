package agentapi

import (
	"context"
	"crypto/x509"
	"sync"
	"time"

	"github.com/dataspace-security/dlp/internal/server/enrollment"
)

// caPoolTTL is how long a built client-CA pool is reused. Short enough that a
// new tenant enrols promptly, long enough that the pool is not rebuilt on every
// handshake of a busy fleet.
const caPoolTTL = 2 * time.Minute

// caPool caches the set of tenant CAs trusted for client authentication.
type caPool struct {
	svc *enrollment.Service

	mu        sync.RWMutex
	pool      *x509.CertPool
	fetchedAt time.Time
}

func newCAPool(svc *enrollment.Service) *caPool {
	return &caPool{svc: svc}
}

// get returns a pool, rebuilding it if the cached one has aged out.
//
// On a rebuild failure the previous pool is served rather than an empty one.
// An empty pool fails every handshake, so a brief database problem would
// disconnect an entire fleet -- and reconnect it all at once afterwards. Note
// that serving a stale pool is not a security relaxation: the pool only decides
// which chains verify, and authorisation still requires a live, unrevoked
// certificate row, which is checked against the database on every request.
//
// The return is never nil. A nil ClientCAs makes crypto/tls fall back to the
// host's system root store when verifying client certificates, which would mean
// any publicly trusted CA could vouch for an agent. An empty pool fails closed;
// nil fails open to the entire public web PKI.
func (p *caPool) get(ctx context.Context) *x509.CertPool {
	p.mu.RLock()
	cached, at := p.pool, p.fetchedAt
	p.mu.RUnlock()

	if cached != nil && time.Since(at) < caPoolTTL {
		return cached
	}

	fresh, err := p.svc.TrustedCAPool(ctx)
	if err != nil {
		if cached != nil {
			return cached
		}
		return x509.NewCertPool()
	}

	p.mu.Lock()
	p.pool, p.fetchedAt = fresh, time.Now()
	p.mu.Unlock()
	return fresh
}

func (p *caPool) invalidate() {
	p.mu.Lock()
	p.fetchedAt = time.Time{}
	p.mu.Unlock()
}
