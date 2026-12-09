package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// relayIdentity is the device's current certificate and the workspace CA,
// for relay connections (feature 35). Read under the identity lock: the
// certificate renews while the agent runs.
func (a *Agent) relayIdentity() (tls.Certificate, *x509.CertPool, error) {
	a.clientMu.RLock()
	certPEM, keyPEM, caPEM := a.id.CertificatePEM, a.id.KeyPEM, a.id.CAPEM
	a.clientMu.RUnlock()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, errors.New("relay: no workspace CA in the identity")
	}
	return cert, pool, nil
}

// relayDir is where a relay keeps package bytes for its site.
func (a *Agent) relayDir() string { return filepath.Join(a.cfg.DataDir, "relay-cache") }

// relayAdd puts a payload this device downloaded into its relay cache, when
// it is a relay.
func (a *Agent) relayAdd(path, sha string) {
	if s := a.relaySrv.Load(); s != nil {
		if err := s.Add(path, sha); err != nil {
			a.log.Debug("could not add a payload to the relay cache", "err", err)
		}
	}
}

// relayLoop runs the patch relay while the signed ops document makes this
// device one, restarting it when its settings change and removing its cache
// when the assignment ends.
func (a *Agent) relayLoop(ctx context.Context) {
	var stop context.CancelFunc
	var current *protocol.RelaySettings
	for {
		var want *protocol.RelaySettings
		if a.ops != nil {
			want = a.ops.Relay()
		}
		changed := (want == nil) != (current == nil) || (want != nil && *want != *current)
		if changed {
			if stop != nil {
				stop()
				stop = nil
				a.relaySrv.Store(nil)
			}
			if want == nil && current != nil {
				_ = os.RemoveAll(a.relayDir())
				a.log.Info("no longer serving packages to the site; the cache was removed")
			}
			current = nil
			if want != nil {
				w := *want
				current = &w
				srv := &patchengine.RelayServer{
					Dir: a.relayDir(), CapBytes: int64(w.CacheMB) << 20,
					Identity: a.relayIdentity, Log: a.log,
				}
				if w.Gateway {
					srv.Fetch = a.relayFetch
				}
				rctx, cancel := context.WithCancel(ctx)
				stop = cancel
				a.relaySrv.Store(srv)
				go func() {
					addr := ":" + strconv.Itoa(w.Port)
					a.log.Info("patch relay listening", "addr", addr, "gateway", w.Gateway, "cache_mb", w.CacheMB,
						"sharing_with_peers", w.Peer)
					if err := srv.Serve(rctx, addr); err != nil && rctx.Err() == nil {
						a.log.Warn("patch relay stopped", "err", err)
					}
				}()
			}
		}
		select {
		case <-ctx.Done():
			if stop != nil {
				stop()
			}
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// relayFetch gets an object for a gateway relay from the control plane: the
// bytes over mTLS, or a presigned or vendor URL fetched without the device
// certificate (https only, unless the control plane itself is plain http).
func (a *Agent) relayFetch(ctx context.Context, sha string) (io.ReadCloser, error) {
	resp, redirect, err := a.api().RelayObject(ctx, sha)
	if err != nil {
		return nil, err
	}
	if resp != nil {
		return resp.Body, nil
	}
	u, err := url.Parse(redirect)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && a.api().BaseIsHTTP())) {
		return nil, fmt.Errorf("relay: refusing redirect to %q", redirect)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != http.StatusOK {
		r.Body.Close()
		return nil, fmt.Errorf("relay: fetch answered %s", r.Status)
	}
	return r.Body, nil
}

// relaySrvPtr is the running relay, if any.
type relaySrvPtr = atomic.Pointer[patchengine.RelayServer]
