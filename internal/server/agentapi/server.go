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
	"crypto/x509"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// maxBodyBytes caps every agent request body. Enrollment is unauthenticated and
// parses a certificate request, which is real CPU, so the cheapest protection
// is refusing to read a large body in the first place.
//
// This is not a substitute for rate limiting at the edge; ratelimit.go's
// checkEnrollRateLimit is a floor under it, not a replacement -- see that
// file's own comment for why a store-backed counter, unlike an in-process
// one, gives a number that means the same thing on every replica.
const maxBodyBytes = 64 << 10

// maxEventBatchBytes is the cap for event uploads specifically. Agents batch at
// 1 MB (docs/AGENT_PROTOCOL.md §2); the headroom covers long Windows paths in a
// full batch without inviting a body that has to be buffered indefinitely.
const maxEventBatchBytes = 4 << 20

// maxCommandResultBytes is the cap for a command answer: a script's result
// is at most protocol.ScriptStdoutCap+ScriptStderrCap per step, for two
// steps, and JSON escaping can multiply that by six.
const maxCommandResultBytes = 512 << 10

const eventsPath = "/api/agent/v1/events"

// findingsPath carries discovery results. Its own route rather than a flag on
// the event upload, because the two have different lifecycles: an event is
// appended and must survive, a finding replaces the last one and is
// re-derivable by the next scan.
const findingsPath = "/api/agent/v1/findings"

// softwarePath carries a device's complete software inventory. Its own route,
// like findings: a report replaces the last one rather than appending, and
// re-deriving it costs one registry read, not a file already inspected and
// gone.
const softwarePath = "/api/agent/v1/software"

// commandsPath is the agent's long-poll for pending operator commands, and
// commandResultPath is where it posts an answer.
const (
	commandsPath      = "/api/agent/v1/commands"
	commandResultPath = "/api/agent/v1/commands/{id}/result"
)

type Server struct {
	svc *enrollment.Service
	// enforcement caches the kill switch for the command long-poll
	// (enforcement_cache.go).
	enforcement enforcementCache
	// heartbeatEvery overrides the interval sent to agents; zero sends
	// HeartbeatInterval, negative sends none (SetHeartbeatInterval).
	heartbeatEvery time.Duration
	// minVersions caches each tenant's minimum supported agent version
	// (minversion.go).
	minVersions minVersionCache
	// bundles, ingest, and commands may be nil, in which case those routes
	// report themselves unconfigured rather than panicking.
	bundles  *bundle.Service
	ingest   *ingest.Service
	commands *commands.Service
	// patch may be nil; see SetPatch.
	patch   PatchDistributor
	db      *store.DB
	log     *slog.Logger
	issuers *issuerCache
	mux     *http.ServeMux
	handle  http.Handler
	reg     *metrics.Registry
	// notifier announces a new approval request; nil-safe, see SetNotifier.
	notifier *notify.Service

	// pollTimeout overrides longPollTimeout when set; see SetPollTimeout.
	pollTimeout time.Duration
	// commandPollTimeout overrides the /commands hold time; see
	// SetCommandPollTimeout.
	commandPollTimeout time.Duration

	// enrollRateLimitWindow and enrollRateLimitMax override the /enroll
	// throttle when set; see SetEnrollRateLimit.
	enrollRateLimitWindow time.Duration
	enrollRateLimitMax    int

	// webhooks announces approval requests the fleet files; nil means no
	// subscribers. See SetWebhooks.
	webhooks *webhooks.Service

	// releases serves agent update binaries; nil until SetAgentReleases.
	// Atomic so it may be set while the listener is already serving.
	releases atomic.Pointer[agentupdate.Catalog]
	// tamper signs agent settings and records tamper reports; nil leaves the
	// heartbeat as it was and the report route unconfigured. See SetTamper.
	tamper *tamper.Service

	// fpWindow and fpMax override the per-device limit on false-positive
	// reports when set; see SetFalsePositiveRateLimit.
	fpWindow time.Duration
	fpMax    int
	// exceptions signs each device's exceptions document; nil leaves the
	// route answering 503. See SetExceptions.
	exceptions *exceptions.Service
	// itops serves the ops document and takes isolation reports, retrieved
	// files and FIM roll-ups; nil leaves those routes answering 503. See
	// SetITOps.
	itops *itops.Service
	// remote is remote connect; nil leaves its routes answering 503. See
	// SetRemote.
	remote *remote.Service
	// activity archives uploaded activity logs; nil leaves the route
	// answering 503. See SetActivityArchive.
	activity ActivityArchive
}

// SetWebhooks wires outbound notices for requests this listener files. Set
// once at startup, like SetPollTimeout; nil-safe at every call site.
func (s *Server) SetWebhooks(w *webhooks.Service) { s.webhooks = w }

func New(svc *enrollment.Service, bundles *bundle.Service, events *ingest.Service,
	cmds *commands.Service, db *store.DB, log *slog.Logger, reg *metrics.Registry) *Server {

	if log == nil {
		log = slog.Default()
	}
	// Required, like ingest.New and enrollment.New, and for the same reason.
	// Registry.Counter tolerates a nil receiver so that a half-wired caller does
	// not crash, which means a nil here would silently discard every series this
	// listener produces -- including the count of events the fleet has lost.
	// That is the precise shape of the bug those constructors were changed for.
	if reg == nil {
		panic("agentapi: a metrics registry is required; pass metrics.New() in tests")
	}
	s := &Server{
		svc:      svc,
		bundles:  bundles,
		ingest:   events,
		commands: cmds,
		db:       db,
		log:      log,
		issuers:  newIssuerCache(svc),
		mux:      http.NewServeMux(),
		reg:      reg,
	}
	s.register()
	// The metrics wrapper goes inside limitBody and directly around the mux: see
	// the note on api.Options.Metrics for why an outer wrapper reads a stale
	// r.Pattern.
	s.handle = limitBody(metrics.Middleware(reg, "agent", s.mux))

	// A new tenant's CA must reach the issuer index before that tenant's first
	// agent comes back to heartbeat -- otherwise it enrols successfully and is
	// then unable to connect until the cache expires.
	svc.OnCACreated(func(uuid.UUID) { s.issuers.invalidate() })

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handle.ServeHTTP(w, r)
}

// route is one entry on the agent listener.
//
// A table rather than a sequence of mux calls, so that "every route except
// enrollment requires a client certificate" is a property something can read.
// It was true by convention and checked by nothing: a route added without
// requireDevice would have passed the entire suite, and an unauthenticated route
// on this listener is reachable by anything that can route to the control plane.
type route struct {
	// Pattern is the ServeMux pattern, method included.
	Pattern string
	Handler http.HandlerFunc
	// Anonymous marks a route deliberately reachable without a client
	// certificate. Exactly one is, and the test enumerates the rest rather than
	// listing them, so a new route is covered the day it is added.
	Anonymous bool
}

func (s *Server) routes() []route {
	return []route{
		// Enrollment is the one agent route without a client certificate: the
		// agent does not have one yet. The enrollment token is the credential.
		{Pattern: "POST /api/agent/v1/enroll", Handler: s.handleEnroll, Anonymous: true},

		// Recovery is the second, and for the same kind of reason: its caller
		// holds a certificate that has expired, which the TLS handshake refuses,
		// so there is no client certificate to authenticate it by. The credential
		// is proof of the expired certificate's private key, checked against what
		// this server recorded.
		{Pattern: "POST /api/agent/v1/certificate/recover", Handler: s.handleRecover, Anonymous: true},

		{Pattern: "POST /api/agent/v1/certificate/renew", Handler: s.handleRenew},
		{Pattern: "POST /api/agent/v1/identity/reidentify", Handler: s.handleReidentify},
		{Pattern: "POST /api/agent/v1/heartbeat", Handler: s.handleHeartbeat},
		{Pattern: "GET /api/agent/v1/policy", Handler: s.handlePolicy},
		{Pattern: "POST " + eventsPath, Handler: s.handleEvents},
		{Pattern: "POST " + findingsPath, Handler: s.handleFindings},
		{Pattern: "POST " + softwarePath, Handler: s.handleSoftware},
		{Pattern: "POST " + neighborsPath, Handler: s.handleNeighbors},
		{Pattern: "POST " + protocol.NetworkScanPath, Handler: s.handleNetworkScan},
		{Pattern: "POST " + protocol.ActivityPath, Handler: s.handleActivity},
		{Pattern: "GET " + vulnCataloguePath, Handler: s.handleVulnCatalogue},
		{Pattern: "POST " + vulnFindingsPath, Handler: s.handleVulnFindings},
		{Pattern: "GET " + commandsPath, Handler: s.handleCommands},
		{Pattern: "POST " + commandResultPath, Handler: s.handleCommandResult},
		{Pattern: "POST " + patchDownloadPath, Handler: s.handlePatchDownload},
		{Pattern: "GET " + patchContentPath, Handler: s.handlePatchContent},
		{Pattern: "GET " + protocol.RelayObjectPath + "{sha}", Handler: s.handleRelayObject},
		{Pattern: "POST " + patchSyncPath, Handler: s.handlePatchSync},
		{Pattern: "POST " + protocol.PatchInstallCheckPath, Handler: s.handlePatchInstallCheck},
		{Pattern: "GET " + patchCataloguePath, Handler: s.handlePatchCatalogue},
		{Pattern: "POST " + patchCatalogueRequestPath, Handler: s.handlePatchCatalogueRequest},
		{Pattern: "POST " + approvalsPath, Handler: s.handleCreateApproval},
		{Pattern: "GET " + approvalStatusPath, Handler: s.handleApprovalStatus},
		{Pattern: "GET " + agentUpdateFilePath, Handler: s.handleAgentUpdateFile},
		{Pattern: "POST " + tamperPath, Handler: s.handleTamperReport},
		{Pattern: "POST " + falsePositivesPath, Handler: s.handleFalsePositive},
		{Pattern: "GET " + protocol.ExceptionsPath, Handler: s.handleExceptions},
		{Pattern: "GET " + protocol.OpsPath, Handler: s.handleOps},
		{Pattern: "GET " + protocol.FileKeysPath, Handler: s.handleFileKeys},
		{Pattern: "POST " + protocol.OpsIsolationPath, Handler: s.handleIsolationReport},
		{Pattern: "PUT " + protocol.RetrievalUploadPath, Handler: s.handleRetrievalUpload},
		{Pattern: "POST " + protocol.FIMReportPath, Handler: s.handleFIMReport},
		{Pattern: "POST " + protocol.BaselineReportPath, Handler: s.handleBaselineReport},
		{Pattern: "POST " + protocol.HostReportPath, Handler: s.handleHostReport},
		{Pattern: "POST " + protocol.RemoteStatePath, Handler: s.handleRemoteState},
		{Pattern: "GET " + protocol.RemoteSignalPath, Handler: s.handleRemoteSignalPoll},
		{Pattern: "POST " + protocol.RemoteSignalPath, Handler: s.handleRemoteSignalPost},
		{Pattern: "GET " + protocol.RemoteICEPath, Handler: s.handleRemoteICE},
	}
}

// register wires the table onto the mux, wrapping everything that is not
// explicitly anonymous.
//
// The wrapping happens here rather than at each entry so that forgetting it is
// not possible: an entry either sets Anonymous or it is authenticated. There is
// no third state to leave out by accident.
func (s *Server) register() {
	for _, rt := range s.routes() {
		if rt.Anonymous {
			s.mux.HandleFunc(rt.Pattern, rt.Handler)
			continue
		}
		s.mux.Handle(rt.Pattern, s.requireDevice(rt.Handler))
	}
}

// TLSConfig returns the listener configuration for the agent port.
//
// ClientAuth is RequestClientCert rather than RequireAndVerify because
// enrolling agents have no certificate yet, and rather than
// VerifyClientCertIfGiven because that mode verifies against ClientCAs and
// names every CA in the pool inside the CertificateRequest. The protocol caps
// that list at 65535 bytes, which a few hundred tenant CAs exceed, and past it
// every handshake fails (capool.go). So ClientCAs stays nil, nothing is
// advertised, and VerifyPeerCertificate does the verification against the
// one tenant CA the leaf's issuer names. A certificate that does not verify
// still fails the handshake; a connection with no certificate still completes
// it, and every route except enrollment then refuses to run.
//
// A nil ClientCAs is safe here only because RequestClientCert never consults
// it. In VerifyClientCertIfGiven or RequireAndVerify a nil pool falls back to
// the host's system roots, which would let any publicly trusted CA vouch for
// an agent; TestCertificateRequestAdvertisesNoCAs pins the mode.
func (s *Server) TLSConfig(serverCert tls.Certificate) *tls.Config {
	base := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequestClientCert,
	}

	// GetConfigForClient runs per handshake, so the verifier closes over that
	// handshake's context: a client that goes away cancels the index refresh
	// its handshake started.
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) { // #nosec G123 -- every request re-verifies the client chain (issuerCache.verifyPeer), covering resumed sessions
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		ctx := hello.Context()
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error { // #nosec G123 -- every request re-verifies the client chain (issuerCache.verifyPeer), covering resumed sessions
			return s.issuers.verifyRaw(ctx, rawCerts)
		}
		return cfg, nil
	}
	return base
}

// RefreshCAPool forces a rebuild of the issuer index, so a newly provisioned
// tenant's first agent does not wait out the cache interval.
func (s *Server) RefreshCAPool() { s.issuers.invalidate() }

// Service exposes the enrollment service for the console API and for tests,
// which need to mint tokens through the same key encryption key.
func (s *Server) Service() *enrollment.Service { return s.svc }

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxBodyBytes)
		// Both batch uploads carry many long Windows paths, so both need the
		// larger cap. The 64 KB default is sized for a heartbeat.
		// A patch sync carries the software inventory, which is the same size
		// class, and so does the software report itself: a Linux desktop
		// lists two thousand packages, well past 64 KB as JSON.
		if r.URL.Path == eventsPath || r.URL.Path == findingsPath || r.URL.Path == patchSyncPath || r.URL.Path == softwarePath ||
			r.URL.Path == protocol.FIMReportPath || r.URL.Path == vulnFindingsPath || r.URL.Path == protocol.HostReportPath {
			limit = maxEventBatchBytes
		}
		// A script's answer carries its capped output, which JSON escaping
		// can grow several times over (protocol.ScriptStdoutCap).
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, commandsPath+"/") &&
			strings.HasSuffix(r.URL.Path, "/result") {
			limit = maxCommandResultBytes
		}
		// A retrieved file: the handler holds it to the retrieval's own cap,
		// this to the most any workspace may set.
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, retrievalUploadPrefix) {
			limit = maxRetrievalUpload
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}
