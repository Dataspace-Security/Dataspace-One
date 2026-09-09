// Package agentapi is the HTTP surface agents talk to.
//
// It is a separate listener from the console API with a separate TLS
// configuration, because the two have opposite requirements: the console
// authenticates humans through an identity provider, while agents authenticate
// with client certificates. Running them on one listener would mean one of the
// two authentication paths is optional on every route.
package agentapi

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"time"

	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// maxBodyBytes caps every agent request body. Enrollment is unauthenticated and
// parses a certificate request, which is real CPU, so the cheapest protection
// is refusing to read a large body in the first place.
//
// This is not a substitute for rate limiting at the edge. An in-process limiter
// across N replicas gives a number that means nothing, so the deployment sets
// per-IP limits on /enroll and this layer does not pretend otherwise.
const maxBodyBytes = 64 << 10

// maxEventBatchBytes is the cap for event uploads specifically. Agents batch at
// 1 MB (docs/AGENT_PROTOCOL.md §2); the headroom covers long Windows paths in a
// full batch without inviting a body that has to be buffered indefinitely.
const maxEventBatchBytes = 4 << 20

const eventsPath = "/api/agent/v1/events"

type Server struct {
	svc *enrollment.Service
	// bundles and ingest may be nil, in which case those routes report
	// themselves unconfigured rather than panicking.
	bundles *bundle.Service
	ingest  *ingest.Service
	db      *store.DB
	log     *slog.Logger
	pool    *caPool
	mux     *http.ServeMux
	handle  http.Handler

	// pollTimeout overrides longPollTimeout when set; see SetPollTimeout.
	pollTimeout time.Duration
}

func New(svc *enrollment.Service, bundles *bundle.Service, events *ingest.Service,
	db *store.DB, log *slog.Logger) *Server {

	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		svc:     svc,
		bundles: bundles,
		ingest:  events,
		db:      db,
		log:     log,
		pool:    newCAPool(svc),
		mux:     http.NewServeMux(),
	}
	s.routes()
	s.handle = limitBody(s.mux)

	// A new tenant's CA must reach the client-CA pool before that tenant's first
	// agent comes back to heartbeat -- otherwise it enrols successfully and is
	// then unable to connect until the cache expires.
	svc.OnCACreated(func(uuid.UUID) { s.pool.invalidate() })

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handle.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Enrollment is the one agent route without a client certificate: the agent
	// does not have one yet. The enrollment token is the credential.
	s.mux.HandleFunc("POST /api/agent/v1/enroll", s.handleEnroll)

	// Everything else requires a verified client certificate.
	s.mux.Handle("POST /api/agent/v1/certificate/renew", s.requireDevice(s.handleRenew))
	s.mux.Handle("POST /api/agent/v1/heartbeat", s.requireDevice(s.handleHeartbeat))
	s.mux.Handle("GET /api/agent/v1/policy", s.requireDevice(s.handlePolicy))
	s.mux.Handle("POST "+eventsPath, s.requireDevice(s.handleEvents))
}

// TLSConfig returns the listener configuration for the agent port.
//
// ClientAuth is VerifyClientCertIfGiven rather than RequireAndVerify because
// enrolling agents have no certificate yet. "If given" still means "verified if
// given" -- an unverifiable certificate fails the handshake -- and every route
// except enrollment refuses to run without one.
func (s *Server) TLSConfig(serverCert tls.Certificate) *tls.Config {
	base := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}

	// GetConfigForClient runs per handshake, so a tenant created a minute ago
	// can enrol devices without restarting the listener.
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.ClientCAs = s.pool.get(hello.Context())
		return cfg, nil
	}
	return base
}

// RefreshCAPool forces a rebuild, so a newly provisioned tenant's first agent
// does not wait out the cache interval.
func (s *Server) RefreshCAPool() { s.pool.invalidate() }

// Service exposes the enrollment service for the console API and for tests,
// which need to mint tokens through the same key encryption key.
func (s *Server) Service() *enrollment.Service { return s.svc }

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxBodyBytes)
		if r.URL.Path == eventsPath {
			limit = maxEventBatchBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}
