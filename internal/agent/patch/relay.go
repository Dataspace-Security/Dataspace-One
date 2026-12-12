package agent

// Patch relays (feature 35). A relay is an enrolled agent an administrator
// chose, in its signed ops document, to serve package bytes to the other
// devices at its site. Peers try their site's relays before the site mirror
// and the server.
//
// Trust: both ends present their device certificates and each checks the
// other's chains to the workspace's issuing CA, and a peer also checks the
// relay's certificate names the relay the server sent it to. A device
// certificate is a client certificate; it is accepted as a relay's server
// identity here, by this narrow check, and nowhere else -- it can never stand
// in for the control plane. The bytes are still checked against the signed
// ticket's SHA-256 and size, so a relay cannot substitute anything; it can
// only fail to help.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

var relayObjectName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// relayObjectsPath is where a relay serves objects: /v1/objects/<sha256>.
const relayObjectsPath = "/v1/objects/"

// agentOU is the organisational unit every device certificate carries.
const agentOU = "dataspace-dssone-agent"

// verifyAgentCert checks raw (leaf first) chains to ca as a workspace device
// certificate, and when want is set that it names device want.
func verifyAgentCert(raw [][]byte, ca *x509.CertPool, want string) error {
	if len(raw) == 0 {
		return errors.New("relay: no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(raw))
	for _, r := range raw {
		c, err := x509.ParseCertificate(r)
		if err != nil {
			return fmt.Errorf("relay: certificate: %w", err)
		}
		certs = append(certs, c)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	leaf := certs[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("relay: certificate is not from this workspace: %w", err)
	}
	ouOK := false
	for _, ou := range leaf.Subject.OrganizationalUnit {
		ouOK = ouOK || ou == agentOU
	}
	if !ouOK {
		return errors.New("relay: not a device certificate")
	}
	if want != "" && leaf.Subject.CommonName != want {
		return fmt.Errorf("relay: certificate names %s, expected %s", leaf.Subject.CommonName, want)
	}
	return nil
}

// Identity is the device's current certificate and the workspace CA; the
// certificate renews, so it is read at each connection.
type Identity func() (tls.Certificate, *x509.CertPool, error)

// RelayClient fetches from relays as this device.
type RelayClient struct {
	Cert tls.Certificate
	CA   *x509.CertPool
	// Identity, when set, is used instead of Cert and CA.
	Identity Identity
	// Dial bounds connecting to a relay, so an unreachable one costs seconds.
	Dial time.Duration
}

// Get asks relay ep for object sha from byte from. A non-success answer is an
// error (the caller moves on to the next source).
func (c *RelayClient) Get(ctx context.Context, ep protocol.RelayEndpoint, sha string, from int64) (*http.Response, error) {
	if !relayObjectName.MatchString(sha) {
		return nil, errors.New("relay: bad object name")
	}
	dial := c.Dial
	if dial <= 0 {
		dial = 5 * time.Second
	}
	cert, ca := c.Cert, c.CA
	if c.Identity != nil {
		var err error
		if cert, ca, err = c.Identity(); err != nil {
			return nil, err
		}
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: dial}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			// The chain is checked below against the workspace CA and the
			// relay's device id; the system roots have no say here.
			InsecureSkipVerify: true, // #nosec G402 -- verified by VerifyConnection against the workspace CA and the expected device
			VerifyConnection: func(cs tls.ConnectionState) error {
				raw := make([][]byte, 0, len(cs.PeerCertificates))
				for _, pc := range cs.PeerCertificates {
					raw = append(raw, pc.Raw)
				}
				return verifyAgentCert(raw, ca, ep.DeviceID)
			},
		},
		TLSHandshakeTimeout:   dial,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.URL+relayObjectsPath+sha, nil)
	if err != nil {
		return nil, err
	}
	if from > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		resp.Body.Close()
		return nil, fmt.Errorf("relay %s answered %s", ep.URL, resp.Status)
	}
	return resp, nil
}

// RelayServer serves cached objects to the site's devices.
type RelayServer struct {
	Dir      string
	CapBytes int64
	Cert     tls.Certificate
	CA       *x509.CertPool
	// Identity, when set, is used instead of Cert and CA.
	Identity Identity
	// Fetch, when set (a gateway), gets an object the relay does not hold.
	Fetch func(ctx context.Context, sha string) (io.ReadCloser, error)
	Log   *slog.Logger

	mu       sync.Mutex
	fetching map[string]bool
	served   int64
}

// Served is the bytes sent to peers so far.
func (s *RelayServer) Served() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served
}

// TLSConfig requires a workspace device certificate from every peer.
func (s *RelayServer) TLSConfig() *tls.Config {
	ident := func() (tls.Certificate, *x509.CertPool, error) {
		if s.Identity != nil {
			return s.Identity()
		}
		return s.Cert, s.CA, nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, _, err := ident()
			return &c, err
		},
		ClientAuth: tls.RequireAnyClientCert,
		// A resumed session would skip VerifyPeerCertificate, so none is kept.
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			_, ca, err := ident()
			if err != nil {
				return err
			}
			return verifyAgentCert(raw, ca, "")
		},
	}
}

// Serve listens on addr until ctx ends.
func (s *RelayServer) Serve(ctx context.Context, addr string) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", addr, s.TLSConfig())
	if err != nil {
		return err
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves on ln (already TLS) until ctx ends.
func (s *RelayServer) ServeListener(ctx context.Context, ln net.Listener) error {
	if s.Log == nil {
		s.Log = slog.Default()
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *RelayServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sha := ""
	if len(r.URL.Path) > len(relayObjectsPath) && r.URL.Path[:len(relayObjectsPath)] == relayObjectsPath {
		sha = r.URL.Path[len(relayObjectsPath):]
	}
	if r.Method != http.MethodGet || !relayObjectName.MatchString(sha) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.Dir, sha)
	f, err := os.Open(path) // #nosec G703 G304 -- a sha256 name inside the relay's own cache directory
	if err != nil {
		if s.Fetch == nil {
			http.NotFound(w, r)
			return
		}
		s.startFetch(sha)
		w.Header().Set("Retry-After", "20")
		http.Error(w, "fetching; try again shortly", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "unreadable", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now) // most recently used: evicted last
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+sha+`"`)
	cw := &countWriter{ResponseWriter: w}
	http.ServeContent(cw, r, "", fi.ModTime(), f)
	s.mu.Lock()
	s.served += cw.n
	s.mu.Unlock()
}

type countWriter struct {
	http.ResponseWriter
	n int64
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

// startFetch gets sha in the background, once at a time.
func (s *RelayServer) startFetch(sha string) {
	s.mu.Lock()
	if s.fetching == nil {
		s.fetching = map[string]bool{}
	}
	if s.fetching[sha] {
		s.mu.Unlock()
		return
	}
	s.fetching[sha] = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.fetching, sha)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.fetchInto(ctx, sha); err != nil {
			s.Log.Warn("relay could not fetch a package for its site", "sha256", sha, "err", err)
		}
	}()
}

// fetchInto downloads sha into the cache (a gateway).
func (s *RelayServer) fetchInto(ctx context.Context, sha string) error {
	rc, err := s.Fetch(ctx, sha)
	if err != nil {
		return err
	}
	defer rc.Close()
	return s.store(rc, sha)
}

// Add puts a verified local file (a payload this device downloaded itself)
// into the cache, so the site's other devices can have it from here.
func (s *RelayServer) Add(path, sha string) error {
	if !relayObjectName.MatchString(sha) {
		return errors.New("relay: bad object name")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, sha)); err == nil {
		return nil
	}
	in, err := os.Open(path) // #nosec G304 -- this agent's own staged payload
	if err != nil {
		return err
	}
	defer in.Close()
	return s.store(in, sha)
}

// store writes r into the cache as sha, keeping it only when the bytes hash
// to sha, then trims the cache to its cap.
func (s *RelayServer) store(r io.Reader, sha string) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".fetch-*")
	if err != nil {
		return err
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(tmp, h), r)
	if err := tmp.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		_ = os.Remove(tmp.Name())
		return cerr
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("relay: bytes hash to %s, not %s", got, sha)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.Dir, sha)); err != nil { // #nosec G703 -- a sha256-named object in the relay's own cache directory (name matched by relayObjectName)
		_ = os.Remove(tmp.Name())
		return err
	}
	s.evict()
	return nil
}

// evict removes the least recently used objects until the cache fits.
func (s *RelayServer) evict() {
	if s.CapBytes <= 0 {
		return
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	type obj struct {
		path string
		size int64
		at   time.Time
	}
	var objs []obj
	var total int64
	for _, e := range entries {
		if !relayObjectName.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		objs = append(objs, obj{filepath.Join(s.Dir, e.Name()), fi.Size(), fi.ModTime()})
		total += fi.Size()
	}
	sort.Slice(objs, func(i, j int) bool { return objs[i].at.Before(objs[j].at) })
	for _, o := range objs {
		if total <= s.CapBytes {
			return
		}
		if os.Remove(o.path) == nil {
			total -= o.size
		}
	}
}
