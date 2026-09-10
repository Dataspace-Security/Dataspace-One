// Package api is the control plane's HTTP surface.
//
// The routing layer is deliberately thin. Its one security-relevant job is to
// establish the authenticated principal before any handler runs, so that every
// query is scoped by store.DB.InTenant to a tenant the caller actually belongs
// to. No handler reads a tenant from the path, the query string, or a header.
package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/oidc"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/simulate"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
)

// TokenVerifier turns a bearer credential into a principal.
//
// M1 backs this with the tenant's IdP (OIDC) for console sessions and with
// device certificates for agents. The interface exists now so that handlers are
// written against a principal from the start.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (tenancy.Principal, error)
}

type Server struct {
	db   *store.DB
	auth TokenVerifier
	// enrollment and bundles may be nil, in which case the endpoints that need
	// them report that the feature is not configured rather than panicking.
	enrollment *enrollment.Service
	bundles    *bundle.Service
	// oidc and sealer are nil when single sign-on is not configured.
	oidc     *oidc.Service
	simulate *simulate.Service
	sealer   pki.Sealer
	// devTokenEnabled tells the sign-in page whether to offer a token box.
	devTokenEnabled bool

	log    *slog.Logger
	mux    *http.ServeMux
	handle http.Handler
}

// Options assemble the console API. Everything but the store is optional; a
// missing dependency makes its endpoints report themselves unconfigured rather
// than panicking.
type Options struct {
	Auth       TokenVerifier
	Enrollment *enrollment.Service
	Bundles    *bundle.Service
	OIDC       *oidc.Service
	Simulate   *simulate.Service
	Sealer     pki.Sealer
	// DevTokenEnabled is true when the development token verifier is in use.
	DevTokenEnabled bool
	Log             *slog.Logger
}

func New(db *store.DB, opt Options) *Server {
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		db: db, auth: opt.Auth, enrollment: opt.Enrollment, bundles: opt.Bundles,
		oidc: opt.OIDC, simulate: opt.Simulate, sealer: opt.Sealer,
		devTokenEnabled: opt.DevTokenEnabled,
		log:             log, mux: http.NewServeMux(),
	}
	s.routes()

	// Outermost first: a panic in authentication should still produce a 500
	// with a request id rather than killing the connection.
	s.handle = requestID(recoverer(s.log, s.mux))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handle.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Unauthenticated: liveness, readiness, and signing in.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("POST /api/v1/session", s.handleCreateSession)
	s.mux.HandleFunc("GET /api/v1/auth/methods", s.handleAuthMethods)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/start", s.handleOIDCStart)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)

	s.mux.Handle("GET /api/v1/auth/oidc/config", s.authenticated(s.handleGetOIDCConfig))
	s.mux.Handle("PUT /api/v1/auth/oidc/config", s.authenticated(s.handlePutOIDCConfig))

	s.mux.Handle("GET /api/v1/session", s.authenticated(s.handleGetSession))
	s.mux.Handle("DELETE /api/v1/session", s.authenticated(s.handleDeleteSession))
	s.mux.Handle("GET /api/v1/summary", s.authenticated(s.handleSummary))

	// Everything below is authenticated. There is no route pattern carrying a
	// tenant id, by design -- see the package comment.
	s.mux.Handle("GET /api/v1/tenant", s.authenticated(s.handleGetTenant))
	s.mux.Handle("GET /api/v1/users", s.authenticated(s.handleListUsers))
	s.mux.Handle("GET /api/v1/devices", s.authenticated(s.handleListDevices))
	s.mux.Handle("GET /api/v1/policies", s.authenticated(s.handleListPolicies))
	s.mux.Handle("GET /api/v1/audit/verify", s.authenticated(s.handleVerifyAudit))

	s.mux.Handle("POST /api/v1/enrollment-tokens", s.authenticated(s.handleCreateEnrollmentToken))
	s.mux.Handle("GET /api/v1/enrollment-tokens", s.authenticated(s.handleListEnrollmentTokens))
	s.mux.Handle("DELETE /api/v1/enrollment-tokens/{id}", s.authenticated(s.handleRevokeEnrollmentToken))

	s.mux.Handle("POST /api/v1/bundles/publish", s.authenticated(s.handlePublishBundle))
	s.mux.Handle("GET /api/v1/bundles", s.authenticated(s.handleListBundles))
	s.mux.Handle("GET /api/v1/devices/quarantined", s.authenticated(s.handleListQuarantinedDevices))

	s.mux.Handle("GET /api/v1/incidents", s.authenticated(s.handleListIncidents))
	s.mux.Handle("POST /api/v1/incidents/{id}/resolve", s.authenticated(s.handleResolveIncident))
	s.mux.Handle("GET /api/v1/events", s.authenticated(s.handleListEvents))

	s.mux.Handle("POST /api/v1/policies", s.authenticated(s.handleCreatePolicy))
	s.mux.Handle("GET /api/v1/policies/{id}", s.authenticated(s.handleGetPolicy))
	s.mux.Handle("PUT /api/v1/policies/{id}", s.authenticated(s.handleUpdatePolicy))
	s.mux.Handle("DELETE /api/v1/policies/{id}", s.authenticated(s.handleDeletePolicy))
	s.mux.Handle("GET /api/v1/policies/{id}/versions", s.authenticated(s.handleListPolicyVersions))

	// Simulation is deliberately its own route rather than a flag on save: the
	// point is to run it *before* committing to anything.
	s.mux.Handle("POST /api/v1/policies/simulate", s.authenticated(s.handleSimulatePolicy))
	s.mux.Handle("POST /api/v1/bundles/simulate", s.authenticated(s.handleSimulateBundle))
}

// authenticated wraps a handler so it only runs with a valid principal.
func (s *Server) authenticated(h http.HandlerFunc) http.Handler {
	return s.authenticate(h)
}
