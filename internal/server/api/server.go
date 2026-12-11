// Package api is the control plane's HTTP surface.
//
// The routing layer is deliberately thin. Its one security-relevant job is to
// establish the authenticated principal before any handler runs, so that every
// query is scoped by store.DB.InTenant to a tenant the caller actually belongs
// to. No handler reads a tenant from the path, the query string, or a header.
package api

import (
	"cmp"
	"context"
	"errors"
	"github.com/dataspace-security/dssone/internal/server/activity"
	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
	"github.com/dataspace-security/dssone/internal/server/flags"
	"github.com/dataspace-security/dssone/internal/server/jobs"
	"github.com/dataspace-security/dssone/internal/server/logring"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/dataset"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	fingerprintsvc "github.com/dataspace-security/dssone/internal/server/fingerprint"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/mailcheck"
	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/servers"

	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/infrapatch"
	"github.com/dataspace-security/dssone/internal/server/insights"
	"github.com/dataspace-security/dssone/internal/server/oidc"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/remediation"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/reports"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	samlsp "github.com/dataspace-security/dssone/internal/server/saml"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/simulate"
	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/telemetry"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TokenVerifier turns a bearer credential into a principal.
//
// M1 backs this with the tenant's IdP (OIDC) for console sessions and with
// device certificates for agents. The interface exists now so that handlers are
// written against a principal from the start.
//
// A service-account token (internal/server/store/service_accounts.go) is
// deliberately not routed through this interface: authenticate checks it
// directly against the database before falling through here, the same way a
// session cookie is checked directly rather than through TokenVerifier. Both
// are database-backed, individually revocable credentials; TokenVerifier is
// for the pluggable schemes that are not.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (tenancy.Principal, error)
}

type Server struct {
	db   *store.DB
	auth TokenVerifier
	// lookupTXT resolves DNS TXT records for email-domain verification
	// (gaps_p3.go); net.DefaultResolver unless Options.LookupTXT is set.
	lookupTXT func(ctx context.Context, name string) ([]string, error)
	// enrollment and bundles may be nil, in which case the endpoints that need
	// them report that the feature is not configured rather than panicking.
	enrollment *enrollment.Service
	bundles    *bundle.Service
	// commands is nil when device commands are not configured, in which case
	// live query reports itself unavailable rather than panicking.
	commands *commands.Service
	// queryWaitTimeout overrides how long handleQueryDevice waits for a
	// device to answer; zero means the package's default. See
	// SetQueryWaitTimeout.
	queryWaitTimeout time.Duration
	// loginRateLimitWindow and loginRateLimitMax override the throttle on
	// POST /api/v1/session; zero means the package's defaults. See
	// SetLoginRateLimit.
	loginRateLimitWindow time.Duration
	loginRateLimitMax    int
	// apiRateLimitWindow and apiRateLimitMax override the throttle every
	// authenticated console endpoint shares; zero means the package's
	// defaults. See SetAPIRateLimit.
	apiRateLimitWindow time.Duration
	apiRateLimitMax    int
	// mailRateLimitWindow and mailRateLimitMax override the throttle on
	// POST /api/v1/mail/check, per add-in token; zero means the package's
	// defaults. See SetMailCheckRateLimit.
	mailRateLimitWindow time.Duration
	mailRateLimitMax    int
	// oidc and sealer are nil when single sign-on is not configured.
	oidc *oidc.Service
	// google is the shared "Sign in with Google" (google_signin.go); nil
	// when the platform client is not configured.
	google *oidc.Google
	// mailer is nil when no SMTP relay is configured, in which case the
	// email-code endpoints report themselves unconfigured rather than
	// panicking -- the same nil-safety every other optional service here
	// follows.
	mailer   mailer.Sender
	simulate *simulate.Service
	// notify fans events out to each person's feed, their email and the
	// workspace routes. Never nil: New builds one from the store and the
	// mailer when none is given, so handlers call it unguarded.
	notify *notify.Service
	// connectors is the cloud and database connector service (PRD 2.7,
	// 1.1): connector records, tests and remediation. Its worker runs from
	// main.go.
	connectors *connectors.Service
	// cloudReader reads discovery sources (PRD 33); nil uses the providers'
	// real hosts. Tests set it through SetCloudReader.
	cloudReader *cloud.Reader
	// automation files native tickets, runs playbooks and sends clean-up
	// links (internal/server/automation).
	automation *automation.Service
	// workflows is the automation workflow engine (PRD 18, workflows.go).
	workflows *automation.Workflows
	// insights is the intelligence plane's analytics (PRD Part H, insights.go).
	insights *insights.Service
	// tamper is tamper protection and the uninstall codes (tamper.go). Nil on
	// a deployment with no key encryption key; its Ready is nil-safe.
	tamper *tamper.Service
	// exceptions grants approved exception requests and issues offline
	// codes (exception_grants.go). Nil-safe through Ready.
	exceptions *exceptions.Service
	// scripts is the script library and its runs (scripts.go).
	scripts scriptState
	// itops is IT operations (itops.go). Nil-safe through Ready.
	itops *itops.Service
	// remediation is discovery remediation (remediation.go, PRD 39).
	remediation *remediation.Service
	// remote is remote connect (remote.go). Nil-safe through Ready.
	remote *remote.Service
	// mail answers the Outlook add-in's on-send checks (mail_addin.go). Nil
	// without a bundle service, when the route answers 503.
	mail *mailcheck.Service
	// rollouts is nil when staged rollout is not configured; the status endpoint
	// then reports rings and history without a promotion assessment.
	rollouts *rollout.Service
	// agentUpdates is nil when agent self-update is not wired; the console
	// then shows the fleet's versions and no way to start an update.
	agentUpdates *agentupdate.Service
	// datasets is nil when exact data matching is not configured.
	datasets *dataset.Service
	// fingerprints is nil when key management is not configured, the same
	// condition datasets follows -- document fingerprints are sealed the
	// same way a dataset's salt is.
	fingerprints *fingerprintsvc.Service
	sealer       pki.Sealer
	// people decides how user references are shown: as recorded, or as
	// pseudonyms until a case is opened (privacy.go).
	people *people.Resolver
	// compliance evaluates control frameworks against this tenant's live data.
	compliance *compliance.Service
	// snapshots files the daily point-in-time record and answers on-demand ones.
	snapshots *compliance.Snapshotter
	// reportPacks produces compliance report packs on demand and keeps the
	// schedules; nil when not configured (the endpoints answer 503).
	reportPacks *reportpack.Service
	// reports runs the Reports area (PRD 19): built-in and custom reports,
	// exports, saved reports, their schedules and share links.
	reports *reports.Service
	// flow is the approval workflow engine (PRD 17). Never nil: New builds
	// one when Options.Flow is nil. The change-approval workflow runs
	// through it (changes.SetFlow).
	flow *approvalflow.Service
	// licensing may be nil, which is the unlicensed deployment; its methods are
	// nil-safe and report exactly that.
	licensing *licensing.Service
	// agentDistDir and outboundHTTP: see Options.
	agentDistDir string
	outboundHTTP *http.Client
	// content describes the detector pack being distributed; zero means none.
	content ContentInfo
	// siemReach is the address policy applied to tenant-supplied destination
	// platformAdminToken guards the platform operations on an account
	// (suspend, unsuspend, record a failed charge); empty disables them.
	platformAdminToken string
	// platformOperators are the addresses that may sign in to the platform
	// console (-platform-operators), lower-cased. Empty disables operator
	// sign-in; the shared token still works if one is set.
	platformOperators map[string]bool
	// licenceGoverned is the on-prem deployment: the signed dslic2 licence is
	// the authority on entitlement and prices, so the superadmin plane's
	// catalogue and entitlement WRITES are refused (409) and reads come from
	// the licence grant rather than the DB catalogue. False in SaaS, where the
	// live feature_prices catalogue and tenant_entitlements are the authority.
	licenceGoverned bool
	// licenceGrant is the DLP grant read from the licence when licenceGoverned;
	// the price-source selector reads features, seats and prices from it. The
	// zero value is fine when licenceGoverned is false (it is never read then).
	licenceGrant license.Grant
	// paymentProvider is the seam a payment processor attaches to. Never nil:
	// New builds the manual provider when Options.PaymentProvider is empty,
	// which is the honest default -- an invoice is recorded as owed and
	// nothing is collected -- and the webhook ingress and the sweep read it
	// through, so the path a gateway takes is already the one that runs.
	paymentProvider billing.Provider
	// accountCache holds each tenant's billing row for accountStateCacheTTL;
	// accountCacheTTL overrides that for tests. See account.go.
	accountCacheMu  sync.Mutex
	accountCache    map[uuid.UUID]cachedAccountState
	accountCacheTTL time.Duration
	// URLs; siemHost is what appears in the CEF header. See internal/server/siem.
	siemReach siem.Reach
	siemHost  string
	// streamClient is Options.StreamHTTPClient.
	streamClient *http.Client
	// agentURL is what an install command tells an endpoint to connect to.
	agentURL string
	// installerURL is the origin the one-line install scripts are served from
	// (agentdist.go), or "" when this deployment does not host the agent.
	installerURL string
	// extensionUpdateURL is Options.ExtensionUpdateURL.
	extensionUpdateURL string
	// devTokenEnabled tells the sign-in page whether to offer a token box.
	devTokenEnabled bool
	// singleTenant lets the sign-in endpoints resolve the organisation unasked.
	singleTenant bool
	// consoleBase is Options.ConsoleURL.
	consoleBase string
	// webhooks may be nil (no sealer to sign with); its methods are nil-safe
	// and Emit is then a no-op, so emission points call it unconditionally.
	webhooks *webhooks.Service
	// patch is the Postgres-backed patch control plane. Nil when no patch
	// repository directory is configured (or no sealer): the patch HTTP
	// surface, which lands in a later phase, then reports itself unconfigured
	// rather than panicking -- the same nil-safety every other optional
	// service here follows.
	patch *patchsvc.Service
	// rolling orchestrates rolling patch runs of server clusters (servers.go,
	// 0572); built on first use from patch and the script library.
	rolling   *servers.Service
	rollingMu sync.Mutex
	// infra is infrastructure patching (infrapatch.go): databases, web
	// servers and middleware, microcode, hypervisors, network devices.
	infra *infrapatch.Service
	// elevation answers whether a caller holds an active time-boxed
	// elevation grant (authz.go). Nil until the elevation feature supplies
	// one through SetElevation; require treats nil as "no grant".
	elevation ElevationChecker
	// changes is the two-person change-approval workflow and breakglass the
	// time-boxed elevation one. Never nil: New builds them, and the default
	// approval mode is direct, so the former changes nothing until a tenant
	// opts in.
	changes    *changeapproval.Service
	breakglass *breakglass.Service
	// status probes the platform for the public status page. Never nil: New
	// builds one from the other options when none is given.
	status *status.Service
	// statusAdminToken guards the platform-level incident writes on the
	// status page; empty disables them. See status.go.
	statusAdminToken string
	// trust is the data behind the public trust page. See trust.go.
	trust *trustSource
	// selfServeSignup is whether the three /api/v1/signup endpoints exist at
	// all; off, they answer 404. See signup.go.
	selfServeSignup bool
	agentPush       bool
	// environment is the operator's -environment (production, staging, ...),
	// reported with the licence for the console's top-bar chip; empty when
	// the operator did not say. See license.go.
	environment string
	// trustedProxies are the peers whose X-Forwarded-For is believed when
	// working out where a request came from; empty believes none. See
	// clientip.go.
	trustedProxies []netip.Prefix
	// lake is the log-lake query seam; lakeEnabled is whether the lake routes
	// exist at all (they answer 404 otherwise). See WithLake and lake.go.
	lake lake.Source
	// activityReader reads the activity archive; nil when the deployment
	// keeps none (-activity-archive off).
	activityReader *activity.Reader
	lakeEnabled    bool
	// webauthn is the passkey relying party, nil without a ConsoleURL to
	// take its RP ID from; samlSP is SAML sign-in (identity.go, saml.go).
	webauthn *webauthn.WebAuthn
	samlSP   *samlsp.Service
	// Stamped at build time.
	version string
	commit  string
	// Object store configuration (from -objectstore-backend flag).
	objectStoreBackend string
	objectStoreBucket  string

	// Control-plane reliability (PRD 23-24, 46): the metrics registry for the
	// middleware counters, operator feature flags, the durable job runner,
	// the outbound circuit breakers and the recent-log ring the support
	// bundle reads. Each has a working default from New.
	metricsReg *metrics.Registry
	flags      *flags.Service
	jobs       *jobs.Runner
	breakers   *breaker.Registry
	logRing    *logring.Ring

	log    *slog.Logger
	mux    *http.ServeMux
	handle http.Handler

	// baseCtx is the server's lifetime: background work a request starts
	// (e.g. the acquisition run-now pass) derives from it so shutdown
	// cancels it. Options.BaseContext; context.Background() when unset.
	baseCtx context.Context

	// touchFailures rate-limits the warning for session activity that
	// could not be recorded (middleware.go).
	touchFailures logLimiter
}

// Options assemble the console API. Everything but the store is optional; a
// missing dependency makes its endpoints report themselves unconfigured rather
// than panicking.
type Options struct {
	// LookupTXT resolves DNS TXT records for email-domain verification. Nil
	// uses the system resolver; tests pass a fake.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// BaseContext is the server's lifetime context, cancelled on shutdown.
	// Background work started by a request derives from it. Nil means
	// context.Background().
	BaseContext context.Context
	// SingleTenant is the private edition: one organisation per deployment, so
	// the sign-in page can resolve it instead of asking which one. Left false in
	// the multi-tenant service even while only one organisation exists yet --
	// the page must still ask, or the second customer's sign-in is the first
	// time anyone finds out it did not.
	SingleTenant bool
	// ConsoleURL is the console's public address (-base-url). Links in
	// email are built from it; without it they fall back to the request's
	// own host, which is only acceptable where nobody can forge one.
	ConsoleURL string
	Auth       TokenVerifier
	Enrollment *enrollment.Service
	Bundles    *bundle.Service
	Commands   *commands.Service
	OIDC       *oidc.Service
	// GoogleSignIn is the shared "Sign in with Google"; nil leaves it off.
	GoogleSignIn *oidc.Google
	// Mailer is nil when no SMTP relay is configured, disabling the email-code
	// sign-in endpoints.
	Mailer   mailer.Sender
	Simulate *simulate.Service
	// Notify is the shared notification fan-out. Nil builds a private one
	// over the same store and mailer -- right for tests, while main.go
	// passes the one the sweeps and ingest also use.
	Notify   *notify.Service
	Rollouts *rollout.Service
	// AgentUpdates runs agent self-update rollouts; nil leaves it off.
	AgentUpdates *agentupdate.Service
	// AgentDistDir is the agent-dist directory (-agent-dist-dir); an
	// offline bundle's agent update is installed beside it. Empty: offline
	// agent updates are recorded but not installed.
	AgentDistDir string
	// OutboundHTTP replaces the HTTP client for container registries,
	// cluster API servers and provider-managed reads. Tests only: in
	// production each builds its own client on SIEMReach.
	OutboundHTTP *http.Client
	Datasets     *dataset.Service
	// PlatformAdminToken is the shared secret behind the platform operations
	// on an account -- suspend, unsuspend, record a failed charge. Empty on
	// a deployment that has none, where those endpoints answer 503.
	PlatformAdminToken string
	// PlatformOperators are the email addresses allowed to sign in, by emailed
	// code, to the platform operator console. A server setting rather than
	// data, so no workspace can grant it; empty disables operator sign-in.
	PlatformOperators []string
	// LicenceGoverned marks the on-prem deployment whose entitlement and prices
	// are fixed by the signed dslic2 licence rather than a live catalogue. Set
	// by main.go when a licence is configured (-tenancy single). On such a
	// deployment the superadmin plane refuses catalogue/entitlement writes and
	// reads prices from LicenceGrant. Left false in the multi-tenant service.
	LicenceGoverned bool
	// LicenceGrant is the DLP grant the price-source selector reads on-prem.
	// Only read when LicenceGoverned is true.
	LicenceGrant license.Grant
	Fingerprints *fingerprintsvc.Service
	Sealer       pki.Sealer
	Compliance   *compliance.Service
	Snapshotter  *compliance.Snapshotter
	// ReportPacks produces compliance report packs (Reports > Report packs).
	ReportPacks *reportpack.Service
	// Licensing is nil on a deployment that is not licensed.
	Licensing *licensing.Service
	// Content describes the detector content pack this deployment distributes.
	Content ContentInfo
	// StreamHTTPClient sends event-stream push batches (stream.go). Nil
	// builds the reach-guarded client every tenant-supplied destination
	// gets; a test passes one that trusts its own TLS receiver.
	StreamHTTPClient *http.Client
	// SIEMReach defaults to ReachPublic, the safe choice: a zero value that
	// allowed private addresses would turn a forgotten wire-up into an SSRF.
	SIEMReach siem.Reach
	SIEMHost  string
	// Connectors is the cloud and database connector service; nil builds
	// one over the same store, sealer and mailer with SIEMReach as its
	// address policy. main.go passes the one its worker uses.
	Connectors *connectors.Service
	// AgentURL is the address endpoints are told to reach -- the public name of
	// the agent mTLS listener, which is not derivable from its bind address
	// behind NAT, a load balancer, or a split-horizon DNS.
	//
	// Empty when the deployment has not set it. The console then shows the
	// placeholder and says so, rather than printing a command built from a
	// guess: an install command with the wrong host in it is one an operator
	// copies, runs on five hundred machines, and debugs for a day.
	AgentURL string
	// InstallerURL is the console's bare origin when it also serves the agent
	// installer (WithAgentDist), and empty when it does not. The console shows a
	// one-line install only when it is set: a line that downloads from a server
	// that has nothing to download is one an administrator runs on a fleet.
	InstallerURL string
	// ExtensionUpdateURL is the browser extension's update manifest when the
	// console also serves the extension (ExtensionUpdateURLFor), else empty.
	ExtensionUpdateURL string
	// DevTokenEnabled is true when the development token verifier is in use.
	DevTokenEnabled bool
	// AgentPush lets administrators install the agent on Linux machines over
	// SSH from the console (agent_push.go). Off by default: only a
	// self-hosted control plane that can reach the machines should turn it on.
	AgentPush bool
	// SelfServeSignup enables self-serve workspace creation (signup.go).
	// Off by default, and the private edition never turns it on: its one
	// tenant is provisioned at install time.
	SelfServeSignup bool
	// Environment is what the operator says this deployment is (the
	// -environment flag, one of ValidEnvironment's values), or empty when
	// they did not say. Reported by GET /api/v1/license; never inferred.
	Environment string
	// Metrics may be nil. It wraps the mux directly rather than being applied by
	// the caller, because requestID clones the request and http.ServeMux writes
	// r.Pattern onto whatever it was handed -- so an outer wrapper reads a stale
	// pattern and every route collapses into one series.
	Metrics *metrics.Registry
	Log     *slog.Logger
	// Status is the probe service the public status page reads; main builds
	// it so the same instance also runs the sampling tick. Nil builds one
	// here from Bundles and OIDC, with no console directory.
	Status *status.Service
	// StatusAdminToken is the bearer credential for posting status incidents
	// (-status-admin-token). Empty disables the write endpoints, which then
	// answer 503. Platform-level rather than tenant-level by design: an
	// incident is a message to every tenant, and no tenant role should be
	// able to post one.
	StatusAdminToken string
	// Trust is the directory the public trust page reads (trust.json,
	// subprocessors.json, advisories.json). Nil uses the copy embedded from
	// docs/trust. See trust.go.
	Trust fs.FS
	// Webhooks delivers outbound notices; nil disables them.
	Webhooks *webhooks.Service
	// Automation is the native-ticketing, playbook and clean-up service.
	// main builds it so the same instance runs the worker; nil builds one
	// here (tests), which acts when called but runs no worker.
	Automation *automation.Service
	// Workflows is the automation workflow engine (PRD 18). main builds it
	// so the same instance runs the loop and receives events; nil builds one
	// here (tests) whose loop nobody runs.
	Workflows *automation.Workflows
	// Insights is the intelligence plane's analytics (PRD Part H). main
	// builds it so the same instance runs the hourly pass; nil builds one
	// here (tests) whose pass nobody runs.
	Insights *insights.Service
	// Patch is the Postgres-backed patch control plane. Nil when no patch
	// repository directory is configured; the patch role is then structurally
	// absent and the api role answers 503 on the /api/v1/patch routes.
	Patch *patchsvc.Service
	// Reports runs the Reports area (PRD 19). main builds it so the same
	// instance runs the schedule pass; nil builds one here (tests), which
	// runs reports and produces files but delivers no schedule on its own.
	Reports *reports.Service
	// Flow is the approval workflow engine (PRD 17). main builds it so the
	// same instance runs the SLA sweep and the automation gate; nil builds
	// one here (tests) whose sweep nobody runs.
	Flow *approvalflow.Service
	// BreakGlass is the elevation service. main builds it so the same
	// instance also runs the expiry sweep; nil builds one here (tests).
	BreakGlass *breakglass.Service
	// PaymentProvider is the seam a payment processor attaches to (
	// internal/server/billing/provider.go): the ledger, the sweep and the
	// webhook ingress all run through it, so main wires the kind the
	// deployment chose (manual or dry-run) and every read of "who collects"
	// answers the same name. Nil runs the manual provider -- the honest
	// default, an invoice recorded as owed and nothing collected -- so a
	// deployment that never configured a gateway still runs the real path.
	PaymentProvider billing.Provider
	// TrustedProxies (-trusted-proxies) are the address ranges of the load
	// balancers and reverse proxies in front of this process. A request
	// whose direct peer is in one of them has its client address read from
	// X-Forwarded-For, rightmost hop that is not itself a trusted proxy;
	// any other request's client is the peer and the header is ignored.
	// Empty trusts nothing, which is right for a process exposed directly.
	// Never used for authorisation; see clientip.go.
	TrustedProxies []netip.Prefix

	// Tamper is the tamper-protection service the agent listener also uses.
	// Nil builds one from Sealer and Bundles, which is what tests get.
	Tamper *tamper.Service
	// Exceptions is the exception-grant service the agent listener also
	// uses. Nil builds one from Sealer and Bundles.
	Exceptions *exceptions.Service
	// ITOps is the IT-operations service (capability switches, isolation,
	// file retrieval, FIM) the agent listener also uses. Nil builds one from
	// Sealer and Bundles.
	ITOps *itops.Service
	// Remote is remote connect, shared with the agent listener. Nil builds
	// one from Sealer and Bundles, which is what tests get.
	Remote *remote.Service
	// MailRecorder records the events the Outlook add-in's checks produce:
	// the ingest pipeline, wired with the lake where there is one. Nil
	// builds an ingest service on this process's database, notifier and
	// webhooks, which is what tests get.
	MailRecorder mailcheck.Recorder
	// HSTSMaxAge is the value written into the Strict-Transport-Security
	// header, in seconds. Zero disables the header entirely.
	HSTSMaxAge int
	// Version and Commit are stamped at build time by scripts/build-release.sh.
	Version string
	Commit  string
	// ObjectStoreBackend and ObjectStoreBucket mirror the -objectstore-backend
	// and -objectstore-s3-bucket flags so the server-info endpoint can report
	// them without importing cmd.
	ObjectStoreBackend string
	ObjectStoreBucket  string

	// Flags is the operator feature-flag service. Nil builds one on db.
	Flags *flags.Service
	// Jobs is the background job runner, shared with the process's worker
	// loop so a job enqueued here wakes it. Nil builds one on db that this
	// server registers its handlers on; the caller runs it.
	Jobs *jobs.Runner
	// Breakers is the outbound circuit-breaker registry shown on the health
	// surfaces. Nil means breaker.Default, which the integrations use.
	Breakers *breaker.Registry
	// LogRing holds the process's recent log lines for the support bundle of
	// a single-tenant deployment. Nil leaves the logs section empty.
	LogRing *logring.Ring
}

func New(db *store.DB, opt Options) *Server {
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	baseCtx := opt.BaseContext
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s := &Server{
		baseCtx:   baseCtx,
		lookupTXT: opt.LookupTXT,
		db:        db, auth: opt.Auth, enrollment: opt.Enrollment, bundles: opt.Bundles,
		commands: opt.Commands,
		oidc:     opt.OIDC, google: opt.GoogleSignIn, mailer: opt.Mailer, simulate: opt.Simulate, rollouts: opt.Rollouts,
		datasets:        opt.Datasets,
		agentUpdates:    opt.AgentUpdates,
		fingerprints:    opt.Fingerprints,
		sealer:          opt.Sealer,
		people:          people.NewResolver(db, opt.Sealer),
		compliance:      opt.Compliance,
		snapshots:       opt.Snapshotter,
		reportPacks:     opt.ReportPacks,
		licensing:       opt.Licensing,
		agentDistDir:    opt.AgentDistDir,
		outboundHTTP:    opt.OutboundHTTP,
		content:         opt.Content,
		siemReach:       opt.SIEMReach,
		streamClient:    opt.StreamHTTPClient,
		siemHost:        cmp.Or(opt.SIEMHost, "dlp"),
		agentURL:        opt.AgentURL,
		installerURL:    opt.InstallerURL,
		devTokenEnabled: opt.DevTokenEnabled,
		singleTenant:    opt.SingleTenant,
		consoleBase:     opt.ConsoleURL,
		selfServeSignup: opt.SelfServeSignup,
		agentPush:       opt.AgentPush,
		environment:     opt.Environment,
		webhooks:        opt.Webhooks,
		patch:           opt.Patch,
		trustedProxies:  opt.TrustedProxies,
		log:             log, mux: http.NewServeMux(),
		version:            opt.Version,
		commit:             opt.Commit,
		objectStoreBackend: opt.ObjectStoreBackend,
		objectStoreBucket:  opt.ObjectStoreBucket,
	}
	s.extensionUpdateURL = opt.ExtensionUpdateURL
	s.status, s.statusAdminToken = opt.Status, opt.StatusAdminToken
	s.trust = newTrustSource(opt.Trust)
	if s.status == nil {
		statusOpt := status.Options{SignerLoaded: opt.Bundles != nil}
		if opt.OIDC != nil {
			statusOpt.Discover = opt.OIDC.CheckIssuer
		}
		s.status = status.New(db, statusOpt)
	}
	s.notify = opt.Notify
	if s.notify == nil {
		s.notify = notify.New(db, notify.Options{
			Mailer: opt.Mailer, Sealer: opt.Sealer, Reach: opt.SIEMReach, Log: log,
		})
	}
	s.automation = opt.Automation
	if s.automation == nil {
		s.automation = automation.New(automation.Options{
			DB: db, Sealer: opt.Sealer, Reach: opt.SIEMReach, Notify: s.notify, Webhooks: opt.Webhooks,
			Mailer: opt.Mailer, BaseURL: opt.ConsoleURL, Log: log,
		})
	}
	s.connectors = opt.Connectors
	if s.connectors == nil {
		s.connectors = &connectors.Service{DB: db, Sealer: opt.Sealer, Mail: opt.Mailer,
			Env: &connectors.Env{Reach: opt.SIEMReach}}
	}
	s.changes = changeapproval.New(db, changeapproval.Options{Webhooks: opt.Webhooks, Log: log})
	s.flow = opt.Flow
	if s.flow == nil {
		s.flow = approvalflow.New(db, approvalflow.Options{Notify: s.notify, Log: log})
	}
	s.flow.SetNotifier(s.notify)
	s.changes.SetFlow(s.flow)
	s.registerChangeExecutors()
	s.registerPublishExecutor()
	s.setupTamper(opt.Tamper)
	s.setupITOps(opt.ITOps)
	s.exceptions = opt.Exceptions
	if s.exceptions == nil && s.sealer != nil && s.bundles != nil {
		s.exceptions = exceptions.New(s.db, s.sealer, s.bundles, s.log)
	}
	s.setupScripts()
	s.setupRemediation()
	s.setupInfraPatch()
	s.setupRemote(opt.Remote)
	if s.bundles != nil {
		rec := opt.MailRecorder
		if rec == nil {
			reg := opt.Metrics
			if reg == nil {
				reg = metrics.New()
			}
			svc := ingest.New(db, time.Now, reg).WithNotifier(s.notify)
			svc.SetWebhooks(opt.Webhooks)
			rec = svc
		}
		// db resolves each add-in device's rollout ring so the add-in enforces the
		// same rollout-gated bundle the endpoints in that ring run (mailcheck's
		// BundleSource is LatestForRing, not Latest).
		s.mail = mailcheck.New(s.bundles, db, rec, time.Now)
	}
	s.breakglass = opt.BreakGlass
	if s.breakglass == nil {
		s.breakglass = breakglass.New(db, breakglass.Options{
			Webhooks: opt.Webhooks, Notify: s.notify, Metrics: opt.Metrics, Log: log,
		})
	}
	// The elevation hook: break-glass and just-in-time grants, asked
	// together on every permission check (authz.go, jit.go).
	s.elevation = elevations{breakglass: s.breakglass, db: db, log: log, now: time.Now}
	s.registerBreakGlassExecutor()
	s.registerJITExecutor()
	s.webauthn = newWebAuthn(opt.ConsoleURL)
	s.samlSP = samlsp.New(db, opt.Sealer, opt.ConsoleURL, nil)
	s.platformAdminToken = opt.PlatformAdminToken
	s.platformOperators = normaliseOperators(opt.PlatformOperators)
	s.licenceGoverned = opt.LicenceGoverned
	s.licenceGrant = opt.LicenceGrant
	s.paymentProvider = opt.PaymentProvider
	if s.paymentProvider == nil {
		s.paymentProvider = billing.Manual{}
	}
	s.setupWorkflows(opt.Workflows)
	s.connectApprovalsToWorkflows()
	// An approved native engine request carries out what it asked for
	// (approval_actions.go).
	s.connectApprovalsToActions()
	s.setupInsights(opt.Insights)
	s.reports = opt.Reports
	if s.reports == nil {
		ropt := reports.Options{Mail: opt.Mailer, ConsoleURL: opt.ConsoleURL, Log: log, Metrics: opt.Metrics}
		if opt.ReportPacks != nil {
			ropt.Signer = opt.ReportPacks
		}
		s.reports = reports.New(db, ropt)
	}
	if opt.Patch != nil {
		s.reports.SetPatch(opt.Patch)
	}
	s.metricsReg = opt.Metrics
	s.flags = opt.Flags
	if s.flags == nil {
		s.flags = flags.NewFromStore(db)
	}
	s.breakers = opt.Breakers
	if s.breakers == nil {
		s.breakers = breaker.Default
	}
	s.jobs = opt.Jobs
	if s.jobs == nil {
		s.jobs = jobs.New(db, opt.Metrics, log)
	}
	s.logRing = opt.LogRing
	s.registerJobHandlers()
	s.routes()

	// Outermost first: a panic in authentication should still produce a 500
	// with a request id rather than killing the connection.
	s.handle = requestID(recoverer(s.log, hsts(s.resolveClientIP(metrics.Middleware(opt.Metrics, "console", deprecationHeaders(opt.Metrics, s.mux))), opt.HSTSMaxAge)))
	return s
}

// WithLake wires the log-lake query seam. Call it once after New and before
// serving, like the other optional services; without it (or with enabled
// false) the lake routes answer 404 and the API surface is as it was.
// Handlers read the fields per request, so no route needs re-registering.
func (s *Server) WithLake(src lake.Source, enabled bool) *Server {
	s.lake = src
	s.lakeEnabled = enabled && src != nil
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handle.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Unauthenticated: liveness, readiness, and signing in.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /api/v1/telemetry.js", telemetry.HandleScript)
	s.mux.HandleFunc("POST /api/v1/telemetry/sentry", telemetry.HandleTunnel)
	s.mux.HandleFunc("POST /api/v1/session", s.handleCreateSession)
	s.mux.HandleFunc("GET /api/v1/auth/methods", s.handleAuthMethods)
	// The Outlook add-in: its own token, never a session (mail_addin.go).
	s.mailRoutes()
	s.mux.HandleFunc("GET /api/v1/auth/oidc/start", s.handleOIDCStart)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.googleSignInRoutes()
	s.mux.HandleFunc("POST /api/v1/auth/otp/request", s.handleRequestOTP)
	s.mux.HandleFunc("POST /api/v1/auth/otp/verify", s.handleVerifyOTP)
	s.localAuthRoutes()
	s.platformGapRoutes()
	s.insightsRoutes()
	// Self-serve workspace sign-up; each answers 404 unless Options.SelfServeSignup.
	s.mux.HandleFunc("GET /api/v1/signup/availability", s.handleSignupAvailability)
	s.mux.HandleFunc("POST /api/v1/signup", s.handleSignup)
	s.mux.HandleFunc("POST /api/v1/signup/verify", s.handleSignupVerify)

	s.mux.Handle("GET /api/v1/auth/oidc/config", s.authenticated(s.handleGetOIDCConfig))
	s.mux.Handle("PUT /api/v1/auth/oidc/config", s.authenticated(s.handlePutOIDCConfig))
	s.mux.Handle("DELETE /api/v1/auth/oidc/config", s.authenticated(s.handleDeleteOIDCConfig))

	s.mux.Handle("GET /api/v1/session", s.authenticated(s.handleGetSession))
	s.mux.Handle("DELETE /api/v1/session", s.authenticated(s.handleDeleteSession))
	s.mux.Handle("GET /api/v1/sessions", s.authenticated(s.handleListSessions))
	s.mux.Handle("DELETE /api/v1/sessions/{id}", s.authenticated(s.handleRevokeSession))
	s.mux.Handle("POST /api/v1/sessions/revoke-others", s.authenticated(s.handleRevokeOtherSessions))
	s.mux.Handle("GET /api/v1/summary", s.authenticated(s.handleSummary))
	// The fleet's protection picture, computed once on the server (internal/
	// server/home) so Home and Devices read the same "Protected", with the
	// specific reason it is not.
	s.mux.Handle("GET /api/v1/home", s.authenticated(s.handleHome))

	// Readable by every role, auditors included: seats and expiry are facts
	// about the installation, and the person who notices the fleet is two
	// devices from its cap should not need to be an administrator.
	s.mux.Handle("GET /api/v1/license", s.authenticated(s.handleGetLicense))

	// What detection content this deployment distributes, and what the fleet is
	// actually running. Two different facts; see the handler.
	s.mux.Handle("GET /api/v1/content", s.authenticated(s.handleGetContent))

	// Server info and settings (owner-only for writes).
	s.mux.Handle("GET /api/v1/admin/server", s.authenticated(s.handleGetServerInfo))
	s.mux.Handle("PUT /api/v1/admin/server", s.authenticated(s.handlePutServerSettings))

	// Everything below is authenticated. There is no route pattern carrying a
	// tenant id, by design -- see the package comment.
	s.mux.Handle("GET /api/v1/tenant", s.authenticated(s.handleGetTenant))
	s.mux.Handle("GET /api/v1/users", s.authenticated(s.handleListUsers))
	s.mux.Handle("GET /api/v1/devices", s.authenticated(s.handleListDevices))
	s.mux.Handle("GET /api/v1/policies", s.authenticated(s.handleListPolicies))
	// The audit log. Open to the auditor role for the same reason the Compliance
	// Center is: reading it is that role's entire purpose. Not open to an
	// analyst -- the log records who viewed match evidence and who was refused
	// it, and reading that is a governance function rather than part of triage.
	s.mux.Handle("GET /api/v1/audit", s.authenticated(s.handleListAudit))
	s.mux.Handle("GET /api/v1/audit/actions", s.authenticated(s.handleAuditActions))
	s.mux.Handle("GET /api/v1/audit/verify", s.authenticated(s.handleVerifyAudit))

	s.mux.Handle("POST /api/v1/enrollment-tokens", s.authenticated(s.handleCreateEnrollmentToken))
	s.mux.Handle("GET /api/v1/enrollment-tokens", s.authenticated(s.handleListEnrollmentTokens))
	s.mux.Handle("DELETE /api/v1/enrollment-tokens/{id}", s.authenticated(s.handleRevokeEnrollmentToken))

	// Service accounts: a first-class, scoped, rotatable identity for a
	// script or integration to authenticate as, checked directly against
	// service_account_tokens in authenticate -- see TokenVerifier's own doc
	// comment for why that bypasses the pluggable verifier.
	s.mux.Handle("POST /api/v1/service-accounts", s.authenticated(s.handleCreateServiceAccount))
	s.mux.Handle("GET /api/v1/service-accounts", s.authenticated(s.handleListServiceAccounts))
	s.mux.Handle("POST /api/v1/service-accounts/{id}/disable", s.authenticated(s.handleDisableServiceAccount))
	s.mux.Handle("POST /api/v1/service-accounts/{id}/tokens", s.authenticated(s.handleCreateServiceAccountToken))
	s.mux.Handle("GET /api/v1/service-accounts/{id}/tokens", s.authenticated(s.handleListServiceAccountTokens))
	s.mux.Handle("DELETE /api/v1/service-accounts/{id}/tokens/{token_id}", s.authenticated(s.handleRevokeServiceAccountToken))

	// API keys: scoped service-account tokens, one account per key name,
	// the Developers page's left column. Built on the rows above rather
	// than beside them -- see migration 0048 and api_keys.go.
	s.mux.Handle("POST /api/v1/api-keys", s.authenticated(s.handleCreateAPIKey))
	s.mux.Handle("GET /api/v1/api-keys", s.authenticated(s.handleListAPIKeys))
	s.mux.Handle("GET /api/v1/api-keys/limits", s.authenticated(s.handleAPIKeyLimits))
	s.mux.Handle("DELETE /api/v1/api-keys/{id}", s.authenticated(s.handleRevokeAPIKey))

	// What an enrollment token or a bundle publish scopes to. Both already
	// accept a device_group_id; this is where one gets made to point at.
	s.mux.Handle("GET /api/v1/device-groups", s.authenticated(s.handleListDeviceGroups))
	s.mux.Handle("POST /api/v1/device-groups", s.authenticated(s.handleCreateDeviceGroup))
	s.mux.Handle("PUT /api/v1/device-groups/{id}/rule", s.authenticated(s.handleUpdateGroupRule))
	s.mux.Handle("PUT /api/v1/device-groups/{id}", s.authenticated(s.handleRenameDeviceGroup))
	s.mux.Handle("DELETE /api/v1/device-groups/{id}", s.authenticated(s.handleDeleteDeviceGroup))
	s.mux.Handle("POST /api/v1/device-groups/preview", s.authenticated(s.handlePreviewGroupRule))
	s.mux.Handle("POST /api/v1/device-groups/evaluate", s.authenticated(s.handleEvaluateGroups))
	s.mux.Handle("GET /api/v1/device-groups/fields", s.authenticated(s.handleGroupFields))

	s.mux.Handle("POST /api/v1/bundles/publish", s.authenticated(s.handlePublishBundle))
	s.mux.Handle("GET /api/v1/bundles", s.authenticated(s.handleListBundles))
	// The publish review (bundle_review.go): what is live and what is not
	// yet, comparison between versions, and restoring an earlier one.
	s.mux.Handle("GET /api/v1/bundles/pending", s.authenticated(s.handleBundlePending))
	s.mux.Handle("GET /api/v1/bundles/compare", s.authenticated(s.handleCompareBundles))
	s.mux.Handle("POST /api/v1/bundles/{version}/restore", s.authenticated(s.handleRestoreBundle))
	s.mux.Handle("GET /api/v1/devices/quarantined", s.authenticated(s.handleListQuarantinedDevices))

	// Whether each device is protected, what applies to it, and its coverage
	// gaps (device_coverage.go). Every role reads; only an admin changes the
	// silent-hours threshold.
	s.mux.Handle("GET /api/v1/devices/coverage", s.authenticated(s.handleCoverageGaps))
	s.mux.Handle("GET /api/v1/devices/{id}/protection", s.authenticated(s.handleDeviceProtection))
	s.mux.Handle("GET /api/v1/devices/{id}/checkins", s.authenticated(s.handleDeviceCheckins))
	// The full activity log: daily counts per channel, and the records.
	s.mux.Handle("GET /api/v1/devices/{id}/activity/daily", s.authenticated(s.handleDeviceActivityDaily))
	s.mux.Handle("GET /api/v1/activity/daily", s.authenticated(s.handleActivityDaily))
	s.mux.Handle("GET /api/v1/activity", s.authenticated(s.handleActivity))
	s.mux.Handle("GET /api/v1/devices/{id}/event-drops", s.authenticated(s.handleDeviceEventDrops))
	s.mux.Handle("GET /api/v1/devices/{id}/mdm", s.authenticated(s.handleDeviceMDM))
	s.mux.Handle("GET /api/v1/mdm", s.authenticated(s.handleGetMDM))
	s.mux.Handle("PUT /api/v1/mdm", s.authenticated(s.handlePutMDM))
	s.mux.Handle("DELETE /api/v1/mdm", s.authenticated(s.handleDeleteMDM))
	s.mux.Handle("POST /api/v1/mdm/read", s.authenticated(s.handleReadMDM))
	s.mux.Handle("GET /api/v1/mdm/unmanaged", s.authenticated(s.handleListMDMUnmanaged))
	// PRD 33: unmanaged device discovery and coverage.
	s.mux.Handle("GET /api/v1/discovery/estate", s.authenticated(s.handleDiscoveryEstate))
	s.mux.Handle("GET /api/v1/discovery/assets", s.authenticated(s.handleListDiscovered))
	s.mux.Handle("GET /api/v1/discovery/unmanaged.csv", s.authenticated(s.handleExportUnmanaged))
	s.mux.Handle("POST /api/v1/discovery/import", s.authenticated(s.handleImportDiscovery))
	s.mux.Handle("POST /api/v1/discovery/assets/{id}/state", s.authenticated(s.handleSetDiscoveredState))
	// PRD 45: partners and the customers' control over them.
	s.mux.Handle("GET /api/v1/partner", s.authenticated(s.handlePartnerSelf))
	s.mux.Handle("GET /api/v1/partner/customers", s.authenticated(s.handlePartnerCustomers))
	s.mux.Handle("POST /api/v1/partner/customers", s.authenticated(s.handlePartnerProvision))
	s.mux.Handle("POST /api/v1/partner/links", s.authenticated(s.handlePartnerRedeem))
	s.mux.Handle("POST /api/v1/partner/customers/{id}/enter", s.authenticated(s.handlePartnerEnter))
	s.mux.Handle("GET /api/v1/partner/staff", s.authenticated(s.handlePartnerStaffList))
	s.mux.Handle("PUT /api/v1/partner/staff/{user}", s.authenticated(s.handlePartnerStaffPut))
	s.mux.Handle("DELETE /api/v1/partner/staff/{user}", s.authenticated(s.handlePartnerStaffDelete))
	s.mux.Handle("GET /api/v1/partner/templates", s.authenticated(s.handlePartnerTemplates))
	s.mux.Handle("POST /api/v1/partner/templates", s.authenticated(s.handleCreatePartnerTemplate))
	s.mux.Handle("POST /api/v1/partner/templates/{id}/versions", s.authenticated(s.handlePublishTemplateVersion))
	s.mux.Handle("DELETE /api/v1/partner/templates/{id}", s.authenticated(s.handleArchivePartnerTemplate))
	s.mux.Handle("GET /api/v1/partner-templates", s.authenticated(s.handleCustomerTemplates))
	s.mux.Handle("GET /api/v1/partner-templates/{id}", s.authenticated(s.handleCustomerTemplateVersion))
	s.mux.Handle("POST /api/v1/partner-templates/{id}/adopt", s.authenticated(s.handleAdoptTemplate))
	s.mux.Handle("DELETE /api/v1/partner-templates/{id}/adoption", s.authenticated(s.handleStopFollowingTemplate))
	s.mux.Handle("GET /api/v1/partner/branding", s.authenticated(s.handleGetPartnerBranding))
	s.mux.Handle("PUT /api/v1/partner/branding", s.authenticated(s.handlePutPartnerBranding))
	s.mux.Handle("PUT /api/v1/partner/branding/logo", s.authenticated(s.handlePutPartnerLogo))
	s.mux.Handle("DELETE /api/v1/partner/branding/logo", s.authenticated(s.handleDeletePartnerLogo))
	s.mux.Handle("GET /api/v1/partner-logo/{partner}", s.authenticated(s.handlePartnerLogo))
	s.mux.Handle("GET /api/v1/managed-by", s.authenticated(s.handleManagedBy))
	s.mux.Handle("GET /api/v1/partner/usage", s.authenticated(s.handlePartnerUsage))
	s.mux.Handle("GET /api/v1/partner-access/usage", s.authenticated(s.handleCustomerUsage))
	s.mux.Handle("PUT /api/v1/devices/{id}/network-observer", s.authenticated(s.handleSetNetworkObserver))
	s.mux.Handle("GET /api/v1/discovery/network-observers", s.authenticated(s.handleListNetworkObservers))
	s.mux.Handle("PUT /api/v1/devices/{id}/network-scanner", s.authenticated(s.handleSetNetworkScanner))
	s.mux.Handle("GET /api/v1/discovery/network-scanners", s.authenticated(s.handleListNetworkScanners))
	s.mux.Handle("POST /api/v1/discovery/import/dhcp", s.authenticated(s.handleImportDHCP))
	// Rule 22: the antivirus and EDR exclusion lists.
	s.mux.Handle("GET /api/v1/agent/av-exclusions", s.authenticated(s.handleAVExclusions))
	s.mux.Handle("GET /api/v1/agent/av-exclusions/{file}", s.authenticated(s.handleAVExclusionsFile))
	s.mux.Handle("GET /api/v1/rollout/ring-sizes", s.authenticated(s.handleGetRingSizes))
	s.mux.Handle("PUT /api/v1/rollout/ring-sizes", s.authenticated(s.handlePutRingSizes))
	s.mux.Handle("GET /api/v1/dead-letters", s.authenticated(s.handleListDeadLetters))
	s.mux.Handle("GET /api/v1/dead-letters/{id}", s.authenticated(s.handleGetDeadLetter))
	s.mux.Handle("POST /api/v1/dead-letters/{id}/replay", s.authenticated(s.handleReplayDeadLetter))
	s.mux.Handle("DELETE /api/v1/dead-letters/{id}", s.authenticated(s.handleDeleteDeadLetter))
	s.mux.Handle("GET /api/v1/partner-access", s.authenticated(s.handlePartnerAccessList))
	s.mux.Handle("POST /api/v1/partner-access/codes", s.authenticated(s.handlePartnerAccessCode))
	s.mux.Handle("PUT /api/v1/partner-access/{partner}", s.authenticated(s.handlePartnerAccessSetRole))
	s.mux.Handle("DELETE /api/v1/partner-access/{partner}", s.authenticated(s.handlePartnerAccessRevoke))
	s.mux.Handle("GET /api/v1/discovery/sources", s.authenticated(s.handleListDiscoverySources))
	s.mux.Handle("PUT /api/v1/discovery/sources/{kind}", s.authenticated(s.handlePutDiscoverySource))
	s.mux.Handle("POST /api/v1/discovery/sources/{kind}/read", s.authenticated(s.handleReadDiscoverySource))
	s.mux.Handle("DELETE /api/v1/discovery/sources/{kind}", s.authenticated(s.handleDeleteDiscoverySource))
	s.mux.Handle("GET /api/v1/images", s.authenticated(s.handleGetImages))
	s.mux.Handle("PUT /api/v1/images", s.authenticated(s.handlePutImages))
	s.mux.Handle("DELETE /api/v1/images", s.authenticated(s.handleDeleteImages))
	s.mux.Handle("POST /api/v1/images/read", s.authenticated(s.handleReadImages))

	// Containers (PRD 7.17, 14, containers.go): registries, image inventory,
	// findings, SBOMs, signatures, base-image advice, promotion policy.
	s.mux.Handle("GET /api/v1/containers/registries", s.authenticated(s.handleListRegistries))
	s.mux.Handle("POST /api/v1/containers/registries", s.authenticated(s.handlePutRegistry))
	s.mux.Handle("PUT /api/v1/containers/registries/{id}", s.authenticated(s.handlePutRegistry))
	s.mux.Handle("DELETE /api/v1/containers/registries/{id}", s.authenticated(s.handleDeleteRegistry))
	s.mux.Handle("POST /api/v1/containers/registries/{id}/scan", s.authenticated(s.handleScanRegistry))
	s.mux.Handle("GET /api/v1/containers/images", s.authenticated(s.handleListImages))
	s.mux.Handle("GET /api/v1/containers/images/detail", s.authenticated(s.handleImageDetail))
	s.mux.Handle("GET /api/v1/containers/images/sbom", s.authenticated(s.handleImageSBOM))
	s.mux.Handle("POST /api/v1/containers/images/rematch", s.authenticated(s.handleRematchImages))
	s.mux.Handle("POST /api/v1/containers/sboms", s.authenticated(s.handleUploadSBOM))
	s.mux.Handle("GET /api/v1/containers/recommendations", s.authenticated(s.handleImageRecommendations))
	s.mux.Handle("GET /api/v1/containers/policy", s.authenticated(s.handleGetContainerPolicy))
	s.mux.Handle("PUT /api/v1/containers/policy", s.authenticated(s.handlePutContainerPolicy))
	s.mux.Handle("POST /api/v1/containers/policy/webhook-token", s.authenticated(s.handleNewWebhookToken))
	s.mux.Handle("GET /api/v1/containers/remediations", s.authenticated(s.handleListContainerRemediations))
	// The admission webhook a cluster's API server calls: authenticated by
	// the secret in the path, not a session (containers.go).
	s.mux.HandleFunc("POST "+AdmissionPath+"{token}", s.handleAdmission)

	// Kubernetes (k8s.go): clusters, inventory, rolling node maintenance.
	s.mux.Handle("GET /api/v1/k8s/clusters", s.authenticated(s.handleListK8sClusters))
	s.mux.Handle("POST /api/v1/k8s/clusters", s.authenticated(s.handlePutCluster))
	s.mux.Handle("PUT /api/v1/k8s/clusters/{id}", s.authenticated(s.handlePutCluster))
	s.mux.Handle("DELETE /api/v1/k8s/clusters/{id}", s.authenticated(s.handleDeleteK8sCluster))
	s.mux.Handle("POST /api/v1/k8s/clusters/{id}/read", s.authenticated(s.handleReadCluster))
	s.mux.Handle("GET /api/v1/k8s/clusters/{id}/maintenance", s.authenticated(s.handleListMaintenance))
	s.mux.Handle("POST /api/v1/k8s/clusters/{id}/maintenance", s.authenticated(s.handleCreateMaintenance))
	s.mux.Handle("POST /api/v1/k8s/maintenance/{id}/{action}", s.authenticated(s.handleMaintenanceAction))

	// Provider-managed updates (PRD 7.18, cloudmanaged.go).
	s.mux.Handle("GET /api/v1/cloud/managed", s.authenticated(s.handleListManaged))
	s.mux.Handle("POST /api/v1/cloud/managed/read", s.authenticated(s.handleReadManaged))
	s.mux.Handle("POST /api/v1/cloud/managed/maintenance", s.authenticated(s.handleRequestMaintenance))
	s.mux.Handle("POST /api/v1/cloud/managed/maintenance/{id}/{decision}", s.authenticated(s.handleDecideMaintenance))

	// Air-gapped operation (PRD 36, airgap.go): offline bundles, the stale
	// catalogue warning, offline licence renewal; distribution regions.
	s.mux.Handle("GET /api/v1/airgap/status", s.authenticated(s.handleAirgapStatus))
	s.mux.Handle("POST /api/v1/airgap/export", s.authenticated(s.handleAirgapExport))
	s.mux.Handle("POST /api/v1/airgap/import", s.authenticated(s.handleAirgapImport))
	s.mux.Handle("GET /api/v1/license/renewal-request", s.authenticated(s.handleLicenseRenewalRequest))
	s.mux.Handle("POST /api/v1/license/renewal", s.authenticated(s.handleLicenseRenewal))
	s.mux.Handle("GET /api/v1/distribution/regions", s.authenticated(s.handleListRegions))
	s.mux.Handle("PUT /api/v1/distribution/regions/{region}", s.authenticated(s.handlePutRegion))
	s.mux.Handle("DELETE /api/v1/distribution/regions/{region}", s.authenticated(s.handleDeleteRegion))

	// India readiness (PRD 49, certin.go).
	s.mux.Handle("GET /api/v1/incidents/{id}/cert-in", s.authenticated(s.handleCERTInReport))
	s.mux.Handle("GET /api/v1/compliance/india-readiness", s.authenticated(s.handleIndiaReadiness))
	s.mux.Handle("GET /api/v1/cloud", s.authenticated(s.handleGetCloud))
	s.mux.Handle("PUT /api/v1/cloud", s.authenticated(s.handlePutCloud))
	s.mux.Handle("DELETE /api/v1/cloud", s.authenticated(s.handleDeleteCloud))
	s.mux.Handle("POST /api/v1/cloud/read", s.authenticated(s.handleReadCloud))
	s.mux.Handle("GET /api/v1/hr", s.authenticated(s.handleGetHR))
	s.mux.Handle("PUT /api/v1/hr", s.authenticated(s.handlePutHR))
	s.mux.Handle("DELETE /api/v1/hr", s.authenticated(s.handleDeleteHR))
	s.mux.Handle("POST /api/v1/hr/read", s.authenticated(s.handleReadHR))
	s.mux.Handle("GET /api/v1/secrets", s.authenticated(s.handleGetSecrets))
	s.mux.Handle("PUT /api/v1/secrets", s.authenticated(s.handlePutSecrets))
	s.mux.Handle("DELETE /api/v1/secrets", s.authenticated(s.handleDeleteSecrets))
	s.mux.Handle("POST /api/v1/secrets/read", s.authenticated(s.handleReadSecrets))
	s.mux.Handle("GET /api/v1/secret-findings", s.authenticated(s.handleSecretFindings))
	s.mux.Handle("GET /api/v1/printers-seen", s.authenticated(s.handleSeenPrinters))
	s.mux.Handle("GET /api/v1/indexed", s.authenticated(s.handleGetIndexed))
	s.mux.Handle("PUT /api/v1/indexed", s.authenticated(s.handlePutIndexed))
	s.mux.Handle("DELETE /api/v1/indexed", s.authenticated(s.handleDeleteIndexed))
	s.mux.Handle("POST /api/v1/indexed/read", s.authenticated(s.handleReadIndexed))
	s.mux.Handle("GET /api/v1/vectors", s.authenticated(s.handleGetVectors))
	s.mux.Handle("PUT /api/v1/vectors", s.authenticated(s.handlePutVectors))
	s.mux.Handle("DELETE /api/v1/vectors", s.authenticated(s.handleDeleteVectors))
	s.mux.Handle("POST /api/v1/vectors/read", s.authenticated(s.handleReadVectors))
	// Cloud and database connectors (PRD 2.7 and 1.1), connectors.go.
	s.mux.Handle("GET /api/v1/connectors", s.authenticated(s.handleListConnectors))
	s.mux.Handle("POST /api/v1/connectors", s.authenticated(s.handleCreateConnector))
	s.mux.Handle("PUT /api/v1/connectors/{id}", s.authenticated(s.handleUpdateConnector))
	s.mux.Handle("DELETE /api/v1/connectors/{id}", s.authenticated(s.handleDeleteConnector))
	s.mux.Handle("POST /api/v1/connectors/{id}/test", s.authenticated(s.handleTestConnector))
	s.mux.Handle("POST /api/v1/connectors/{id}/sync", s.authenticated(s.handleSyncConnector))
	s.mux.Handle("GET /api/v1/connectors/{id}/actions", s.authenticated(s.handleConnectorActions))
	s.mux.Handle("GET /api/v1/connectors/findings", s.authenticated(s.handleConnectorFindings))
	s.mux.Handle("POST /api/v1/connectors/findings/{id}/actions", s.authenticated(s.handleConnectorRemediate))
	s.mux.Handle("GET /api/v1/saas", s.authenticated(s.handleGetSaaS))
	s.mux.Handle("PUT /api/v1/saas", s.authenticated(s.handlePutSaaS))
	s.mux.Handle("DELETE /api/v1/saas", s.authenticated(s.handleDeleteSaaS))
	s.mux.Handle("POST /api/v1/saas/read", s.authenticated(s.handleReadSaaS))
	s.mux.Handle("GET /api/v1/ai-host-tiers", s.authenticated(s.handleGetAIHostTiers))
	s.mux.Handle("PUT /api/v1/ai-host-tiers", s.authenticated(s.handlePutAIHostTiers))
	s.mux.Handle("POST /api/v1/ai-host-tiers/read", s.authenticated(s.handleReadAIHostTiers))
	s.mux.Handle("GET /api/v1/ai-hosts-seen", s.authenticated(s.handleSeenAIHosts))
	s.mux.Handle("GET /api/v1/ai-governance", s.authenticated(s.handleAIGovernance))
	s.mux.Handle("POST /api/v1/screen", s.authenticated(s.handleScreenSample))
	s.mux.Handle("GET /api/v1/mcp-processes", s.authenticated(s.handleGetMCPProcesses))
	s.mux.Handle("PUT /api/v1/mcp-processes", s.authenticated(s.handlePutMCPProcesses))
	s.mux.Handle("GET /api/v1/coverage/settings", s.authenticated(s.handleGetCoverageSettings))
	s.mux.Handle("PUT /api/v1/coverage/settings", s.authenticated(s.handleSetCoverageSettings))
	// The tenant's corporate email domains, for destination.account
	// (corporate_domains.go). Every role reads; policy publishers change it.
	s.mux.Handle("GET /api/v1/corporate-domains", s.authenticated(s.handleGetCorporateDomains))
	s.mux.Handle("PUT /api/v1/corporate-domains", s.authenticated(s.handleSetCorporateDomains))
	// Employee privacy (privacy.go): pseudonyms until a case is opened, the
	// coaching notes a block or warn message links to, and the tuning count
	// of employees' "Report as false positive".
	s.mux.Handle("GET /api/v1/privacy", s.authenticated(s.handleGetPrivacy))
	s.mux.Handle("PUT /api/v1/privacy", s.authenticated(s.handleSetPrivacy))
	s.mux.Handle("GET /api/v1/privacy/monitoring-exclusions", s.authenticated(s.handleGetMonitoringExclusions))
	s.mux.Handle("PUT /api/v1/privacy/monitoring-exclusions", s.authenticated(s.handlePutMonitoringExclusions))
	s.mux.Handle("GET /api/v1/privacy/records-of-processing", s.authenticated(s.handleRecordsOfProcessing))
	s.mux.Handle("GET /api/v1/coaching", s.authenticated(s.handleGetCoaching))
	s.mux.Handle("PUT /api/v1/coaching/{topic}", s.authenticated(s.handleSetCoachingOverride))
	s.mux.Handle("POST /api/v1/incidents/{id}/reveal", s.authenticated(s.handleRevealIncident))
	// Four-eyes reveal (PRD 38): one asks, a different person approves.
	s.mux.Handle("GET /api/v1/incidents/{id}/reveal-requests", s.authenticated(s.handleListIncidentRevealRequests))
	s.mux.Handle("POST /api/v1/incidents/{id}/reveal-requests", s.authenticated(s.handleCreateRevealRequest))
	s.mux.Handle("GET /api/v1/reveal-requests", s.authenticated(s.handleListPendingRevealRequests))
	s.mux.Handle("POST /api/v1/reveal-requests/{id}/approve", s.authenticated(s.handleDecideRevealRequest(true)))
	s.mux.Handle("POST /api/v1/reveal-requests/{id}/deny", s.authenticated(s.handleDecideRevealRequest(false)))
	s.mux.Handle("POST /api/v1/reveal-requests/{id}/cancel", s.authenticated(s.handleCancelRevealRequest))
	s.mux.Handle("GET /api/v1/false-positive-reports/summary", s.authenticated(s.handleEmployeeReportSummary))
	s.mux.Handle("GET /api/v1/members/{id}/policies", s.authenticated(s.handleMemberPolicies))

	// Taking a device out of service. Admin-only and audited: retiring cuts a
	// machine off the fleet and blocks its machine id from enrolling again, which
	// is the answer to "a laptop was stolen". Revoking without retiring is the
	// suspected-key-compromise case, where the machine is still ours.
	s.mux.Handle("GET /api/v1/devices/{id}", s.authenticated(s.handleGetDevice))
	s.mux.Handle("POST /api/v1/devices/{id}/retire", s.authenticated(s.handleRetireDevice))
	s.mux.Handle("POST /api/v1/devices/{id}/remove-agent", s.authenticated(s.handleRemoveAgent))
	s.mux.Handle("POST /api/v1/devices/{id}/agent-restart", s.authenticated(s.handleRestartAgent))
	s.mux.Handle("POST /api/v1/devices/{id}/quarantine/{qid}/{action}", s.authenticated(s.handleQuarantineAction))
	s.mux.Handle("POST /api/v1/devices/push/probe", s.authenticated(s.handleAgentPushProbe))
	s.mux.Handle("POST /api/v1/devices/push", s.authenticated(s.handleAgentPush))
	s.mux.Handle("GET /api/v1/app-control/rules", s.authenticated(s.handleListAppRules))
	s.registerServerRoutes()
	s.mux.Handle("GET /api/v1/security/threat-model", s.authenticated(s.handleThreatModel))
	s.mux.Handle("GET /api/v1/file-keys", s.authenticated(s.handleListFileKeys))
	s.mux.Handle("POST /api/v1/file-keys/rotate", s.authenticated(s.handleRotateFileKey))
	s.mux.Handle("POST /api/v1/encrypted-files/open", s.authenticated(s.handleRecoverFile))
	s.mux.Handle("POST /api/v1/app-control/rules", s.authenticated(s.handleAddAppRule))
	s.mux.Handle("DELETE /api/v1/app-control/rules/{id}", s.authenticated(s.handleDeleteAppRule))
	s.mux.Handle("GET /api/v1/app-control/learning", s.authenticated(s.handleAppLearning))
	s.mux.Handle("GET /api/v1/app-control/launches", s.authenticated(s.handleAppLaunches))
	s.mux.Handle("GET /api/v1/app-control/local-admins", s.authenticated(s.handleLocalAdmins))
	s.mux.Handle("GET /api/v1/app-control/status", s.authenticated(s.handleAppControlStatus))
	s.mux.Handle("GET /api/v1/app-control/unauthorized-software", s.authenticated(s.handleUnauthorizedSoftware))
	s.mux.Handle("POST /api/v1/app-control/authorizations", s.authenticated(s.handleCreateAppAuthorization))
	s.mux.Handle("POST /api/v1/devices/{id}/reinstate", s.authenticated(s.handleReinstateDevice))
	s.mux.Handle("POST /api/v1/devices/{id}/revoke-certificates", s.authenticated(s.handleRevokeDeviceCertificates))

	// Live ad-hoc query: dispatch a bounded, agent-answerable question to one
	// device and wait for its reply. Open to the same roles as triage, not
	// admin-only -- see investigatorOr403.
	s.mux.Handle("POST /api/v1/devices/{id}/query", s.authenticated(s.handleQueryDevice))

	// Remote label-floor write: the console-dispatched side of dssonectl label
	// set/clear. Admin-only, unlike the read-only query above -- see
	// handleSetLabelFloor.
	s.mux.Handle("POST /api/v1/devices/{id}/label", s.authenticated(s.handleSetLabelFloor))

	// Remote approvals for the browser/AI-prompt channel's `approve` verdict:
	// the queue an approve policy files into, and the decision that lets a
	// device's later retry through. Same roles as the live query and triage.
	s.mux.Handle("GET /api/v1/approvals", s.authenticated(s.handleListApprovals))
	s.mux.Handle("GET /api/v1/approvals/decided", s.authenticated(s.handleListDecidedApprovals))
	s.mux.Handle("POST /api/v1/approvals/{id}/decide", s.authenticated(s.handleDecideApproval))
	// Approved exceptions in force, revoking one early, and offline codes
	// (exception_grants.go).
	s.mux.Handle("GET /api/v1/exceptions", s.authenticated(s.handleListExceptions))
	s.mux.Handle("POST /api/v1/exceptions/{id}/revoke", s.authenticated(s.handleRevokeException))
	s.mux.Handle("POST /api/v1/devices/{id}/exception-code", s.authenticated(s.handleExceptionCode))

	s.mux.Handle("GET /api/v1/incidents", s.authenticated(s.handleListIncidents))
	s.mux.Handle("POST /api/v1/incidents/{id}/resolve", s.authenticated(s.handleResolveIncident))
	s.mux.Handle("POST /api/v1/incidents/{id}/assign", s.authenticated(s.handleAssignIncident))
	s.mux.Handle("POST /api/v1/incidents/{id}/status", s.authenticated(s.handleSetIncidentStatus))
	// Every lifecycle transition the incident has made, with who and why
	// (0451, incident_lifecycle.go).
	s.mux.Handle("GET /api/v1/incidents/{id}/status-history", s.authenticated(s.handleIncidentStatusHistory))
	s.mux.Handle("GET /api/v1/incidents/{id}/notes", s.authenticated(s.handleListIncidentNotes))
	s.mux.Handle("POST /api/v1/incidents/{id}/notes", s.authenticated(s.handleAddIncidentNote))
	s.mux.Handle("GET /api/v1/incidents/{id}/breach-notification", s.authenticated(s.handleDraftBreachNotification))
	s.mux.Handle("POST /api/v1/incidents/{id}/ticket", s.authenticated(s.handleCreateTicket))
	// The triage inbox: tags, bulk actions, escalation to the subject's
	// manager, tuning and trusted activity (triage_inbox.go).
	s.registerTriageInbox()
	// The script library, runs and their history (scripts.go).
	s.registerScripts()

	// The one endpoint gated on a grant beyond tenancy, and audited on every
	// read including the refusals.
	s.mux.Handle("GET /api/v1/events/{id}/evidence", s.authenticated(s.handleEventEvidence))
	s.mux.Handle("GET /api/v1/events/{id}/transcript", s.authenticated(s.handleEventTranscript))
	s.mux.Handle("GET /api/v1/ai-transcript", s.authenticated(s.handleGetAITranscriptSetting))
	s.mux.Handle("PUT /api/v1/ai-transcript", s.authenticated(s.handlePutAITranscriptSetting))
	s.mux.Handle("GET /api/v1/events/removable", s.authenticated(s.handleRemovableEstate))
	s.mux.Handle("GET /api/v1/events", s.authenticated(s.handleListEvents))
	// The events of one user action (PRD 50 correlation id).
	s.mux.Handle("GET /api/v1/correlations/{id}/events", s.authenticated(s.handleCorrelatedEvents))
	s.mux.Handle("GET /api/v1/analytics/data-flow", s.authenticated(s.handleDataFlow))
	s.mux.Handle("GET /api/v1/me/events", s.authenticated(s.handleMyEvents))
	// Self-scoped audit log: any role may read its own rows, unlike /audit
	// above which stays auditor-gated -- see handleMyAudit's own comment.
	s.mux.Handle("GET /api/v1/me/audit", s.authenticated(s.handleMyAudit))

	s.mux.Handle("POST /api/v1/policies", s.authenticated(s.handleCreatePolicy))
	s.mux.Handle("GET /api/v1/policies/{id}", s.authenticated(s.handleGetPolicy))
	s.mux.Handle("PUT /api/v1/policies/{id}", s.authenticated(s.handleUpdatePolicy))
	s.mux.Handle("DELETE /api/v1/policies/{id}", s.authenticated(s.handleDeletePolicy))
	s.mux.Handle("POST /api/v1/policies/{id}/enabled", s.authenticated(s.handleSetPolicyEnabled))
	s.mux.Handle("POST /api/v1/policies/{id}/stage", s.authenticated(s.handleSetPolicyStage))
	s.mux.Handle("GET /api/v1/policies/evidence", s.authenticated(s.handlePolicyEvidence))
	s.mux.Handle("GET /api/v1/policies/export", s.authenticated(s.handleExportPolicies))
	s.mux.Handle("GET /api/v1/policy-templates", s.authenticated(s.handleListPolicyTemplates))
	s.mux.Handle("GET /api/v1/classifiers", s.authenticated(s.handleListClassifiers))
	s.mux.Handle("POST /api/v1/policies/import", s.authenticated(s.handleImportPolicies))
	s.mux.Handle("GET /api/v1/policies/{id}/versions", s.authenticated(s.handleListPolicyVersions))
	s.mux.Handle("POST /api/v1/policies/{id}/versions/{version}/restore", s.authenticated(s.handleRestorePolicyVersion))

	// Simulation is deliberately its own route rather than a flag on save: the
	// point is to run it *before* committing to anything.
	s.mux.Handle("POST /api/v1/policies/simulate", s.authenticated(s.handleSimulatePolicy))
	s.mux.Handle("GET /api/v1/device-control/rules", s.authenticated(s.handleListDeviceControlRules))
	s.mux.Handle("POST /api/v1/device-control/order", s.authenticated(s.handleReorderDeviceControlRules))
	s.mux.Handle("POST /api/v1/bundles/simulate", s.authenticated(s.handleSimulateBundle))

	// Staged rollout and the kill switch (ADR-0004 §3, §4).
	s.mux.Handle("GET /api/v1/fleet-releases", s.authenticated(s.handleListFleetReleases))
	s.mux.Handle("GET /api/v1/fleet-releases/{id}", s.authenticated(s.handleGetFleetRelease))
	s.mux.Handle("GET /api/v1/fleet-releases/{id}/history", s.authenticated(s.handleFleetReleaseHistory))
	s.mux.Handle("POST /api/v1/fleet-releases/{id}/{action}", s.authenticated(s.handleFleetReleaseAction))
	s.mux.Handle("GET /api/v1/rollouts", s.authenticated(s.handleRolloutStatus))
	s.mux.Handle("GET /api/v1/rollouts/window", s.authenticated(s.handleGetRolloutWindow))
	s.mux.Handle("PUT /api/v1/rollouts/window", s.authenticated(s.handleSetRolloutWindow))
	s.mux.Handle("POST /api/v1/rollouts/{id}/promote", s.authenticated(s.handlePromoteRollout))
	s.mux.Handle("POST /api/v1/rollouts/{id}/promote-all", s.authenticated(s.handlePromoteRolloutThroughRings))
	s.mux.Handle("POST /api/v1/rollouts/{id}/halt", s.authenticated(s.handleHaltRollout))
	s.mux.Handle("POST /api/v1/rollouts/{id}/pause", s.authenticated(s.handlePauseRollout))
	s.mux.Handle("POST /api/v1/rollouts/{id}/resume", s.authenticated(s.handleResumeRollout))
	s.mux.Handle("POST /api/v1/rollouts/{id}/rollback", s.authenticated(s.handleRollbackRollout))
	// Agent self-update through the same rings (agentupdate.go).
	s.registerReplayExecutor(store.ChangeActionAgentUpdateStart)
	s.mux.Handle("GET /api/v1/agent-update", s.authenticated(s.handleAgentUpdateStatus))
	s.mux.Handle("POST /api/v1/agent-update", s.authenticated(s.handleStartAgentUpdate))
	s.mux.Handle("POST /api/v1/agent-update/{id}/promote", s.authenticated(s.handlePromoteAgentUpdate))
	s.mux.Handle("POST /api/v1/agent-update/{id}/promote-all", s.authenticated(s.handlePromoteAgentUpdateThroughRings))
	s.mux.Handle("POST /api/v1/agent-update/{id}/halt", s.authenticated(s.handleHaltAgentUpdate))
	s.mux.Handle("POST /api/v1/agent-update/{id}/pause", s.authenticated(s.handlePauseAgentUpdate))
	s.mux.Handle("POST /api/v1/agent-update/{id}/resume", s.authenticated(s.handleResumeAgentUpdate))
	s.mux.Handle("POST /api/v1/agent-update/{id}/rollback", s.authenticated(s.handleRollbackAgentUpdate))
	s.mux.Handle("GET /api/v1/devices/{id}/agent-update", s.authenticated(s.handleDeviceAgentUpdate))
	s.mux.Handle("POST /api/v1/devices/{id}/agent-update", s.authenticated(s.handleDeviceAgentUpdateNow))
	s.mux.Handle("PUT /api/v1/devices/{id}/agent-update/mode", s.authenticated(s.handleSetDeviceAgentUpdateMode))
	s.mux.Handle("PUT /api/v1/agent-update/auto", s.authenticated(s.handleSetAgentAutoUpdate))
	s.mux.Handle("GET /api/v1/enforcement", s.authenticated(s.handleGetEnforcement))
	s.mux.Handle("PUT /api/v1/enforcement", s.authenticated(s.handleSetEnforcement))

	// Patch management (internal/server/patch). Reads are open to any
	// authenticated caller; every mutation is owner/admin. Each answers 503
	// "patch control plane not configured" while s.patch is nil.
	s.mux.Handle("GET /api/v1/patch/packages", s.authenticated(s.handleListPatchPackages))
	s.mux.Handle("GET /api/v1/patch/packages/{id}/lifecycle", s.authenticated(s.handlePatchLifecycle))
	s.mux.Handle("DELETE /api/v1/patch/packages/{id}", s.authenticated(s.handlePurgePatchPackage))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/{action}", s.authenticated(s.handlePatchPackageAction))
	s.mux.Handle("GET /api/v1/patch/deployments", s.authenticated(s.handleListPatchDeployments))
	s.mux.Handle("GET /api/v1/patch/install-halt", s.authenticated(s.handleGetPatchInstallHalt))
	s.mux.Handle("POST /api/v1/patch/install-halt", s.authenticated(s.handleSetPatchInstallHalt))
	s.mux.Handle("POST /api/v1/patch/deployments", s.authenticated(s.handleCreatePatchDeployment))
	s.mux.Handle("GET /api/v1/patch/deployments/{id}", s.authenticated(s.handleGetPatchDeployment))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/{action}", s.authenticated(s.handlePatchDeploymentAction))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/approve", s.authenticated(s.handleApprovePatchDeployment))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/reject", s.authenticated(s.handleRejectPatchDeployment))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/install", s.authenticated(s.handleInstallPatchDeployment))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/retry-failed", s.authenticated(s.handleRetryFailedPatchDeployment))
	s.mux.Handle("GET /api/v1/patch/needed", s.authenticated(s.handleListPatchNeeded))
	// Bundle intake (owner/admin; an admin API key with patch:intake) and the
	// tenant's trusted bundle-signing keys it verifies against.
	s.mux.Handle("POST /api/v1/patch/bundles", s.authenticated(s.handleUploadPatchBundle))
	s.mux.Handle("POST /api/v1/patch/held", s.authenticated(s.handleImportHeldPackage))
	s.mux.Handle("GET /api/v1/patch/keys", s.authenticated(s.handleListPatchKeys))
	s.mux.Handle("POST /api/v1/patch/keys", s.authenticated(s.handleRegisterPatchKey))
	s.mux.Handle("POST /api/v1/patch/keys/{key_id}/retire", s.authenticated(s.handleRetirePatchKey))
	// Patch reports: CSV and PDF exports (G-80/G-81).
	s.mux.Handle("GET /api/v1/patch/reports", s.authenticated(s.handlePatchReport))
	s.mux.Handle("GET /api/v1/patch/reports/fleet-trend", s.authenticated(s.handlePatchFleetTrend))
	// Patching live: compliance, the one Patches list, KEV, rules, rings,
	// reboots and compensating controls (patch_live.go).
	s.patchLiveRoutes()
	// Native-source packages and Windows channel settings (patch_channels.go).
	s.patchChannelRoutes()
	s.infraRoutes()
	// Configuration baselines (baselines.go).
	s.baselineRoutes()
	// Blackouts, stops, dead letters, diagnostics, Wake-on-LAN, encryption
	// escrow, the self-service catalogue and rule holds (patch_ops.go).
	s.patchOpsRoutes()
	// Control-plane reliability, support bundles and release management
	// (reliability.go, support_bundle.go, release_mgmt.go, editions.go).
	s.reliabilityRoutes()
	s.supportBundleRoutes()
	s.releaseMgmtRoutes()
	s.editionRoutes()
	// Acquisition imports, library, intel and requests (patch_acquisition.go).
	s.patchImportRoutes()

	// Whether the fleet *can* block, as distinct from whether it is *willing* to.
	// The kill switch above answers the second; only this one answers the first,
	// and the two read as a single fact until the shim health was stored.
	s.mux.Handle("GET /api/v1/enforcement/capability",
		s.authenticated(s.handleEnforcementCapability))

	// The person's workspaces across tenants, and the switch between them.
	// Any role: it is a fact about the person, resolved by email, and every
	// number on it is computed inside the tenant it describes.
	s.mux.Handle("GET /api/v1/workspaces", s.authenticated(s.handleListWorkspaces))
	s.mux.Handle("GET /api/v1/organization", s.authenticated(s.handleGetOrganization))
	s.mux.Handle("POST /api/v1/organization", s.authenticated(s.handleCreateOrganization))
	s.mux.Handle("PUT /api/v1/organization", s.authenticated(s.handleRenameOrganization))
	s.mux.Handle("POST /api/v1/organization/workspaces", s.authenticated(s.handleAttachWorkspace))
	s.mux.Handle("DELETE /api/v1/organization/workspaces/{slug}", s.authenticated(s.handleDetachWorkspace))
	s.mux.Handle("POST /api/v1/workspaces/{slug}/switch", s.authenticated(s.handleSwitchWorkspace))
	s.mux.Handle("PUT /api/v1/devices/{id}/ring", s.authenticated(s.handlePinDeviceRing))
	s.mux.Handle("DELETE /api/v1/devices/{id}/ring", s.authenticated(s.handleUnpinDeviceRing))

	// Exact data matching. The upload carries the tenant's customer list, so it
	// is admin-only and the body is streamed rather than buffered.
	s.mux.Handle("GET /api/v1/inventory", s.authenticated(s.handleInventory))
	s.mux.Handle("GET /api/v1/findings", s.authenticated(s.handleListFindings))
	s.mux.Handle("GET /api/v1/discovery/exclusions", s.authenticated(s.handleDiscoveryExclusions))
	s.mux.Handle("PUT /api/v1/discovery/exclusions", s.authenticated(s.handlePutDiscoveryExclusions))
	s.mux.Handle("GET /api/v1/software", s.authenticated(s.handleListSoftware))
	s.mux.Handle("GET /api/v1/vulnerabilities", s.authenticated(s.handleVulnCatalogue))
	s.mux.Handle("POST /api/v1/vulnerabilities", s.authenticated(s.handleImportVulnCatalogue))
	s.mux.Handle("GET /api/v1/vulnerabilities/findings", s.authenticated(s.handleVulnFindings))

	s.mux.Handle("GET /api/v1/datasets", s.authenticated(s.handleListDatasets))
	s.mux.Handle("POST /api/v1/datasets", s.authenticated(s.handleUploadDataset))
	s.mux.Handle("DELETE /api/v1/datasets/{name}", s.authenticated(s.handleDeleteDataset))

	s.mux.Handle("GET /api/v1/fingerprints", s.authenticated(s.handleListFingerprints))
	s.mux.Handle("POST /api/v1/fingerprints", s.authenticated(s.handleUploadFingerprint))
	s.mux.Handle("DELETE /api/v1/fingerprints/{name}", s.authenticated(s.handleDeleteFingerprint))

	// A tenant's own custom label hierarchy, beyond the four built-in

	// Outbound webhooks. Admin-only throughout, reads included: see
	// webhooks.go. The deliveries routes sit under /webhooks/deliveries, which
	// the mux keeps apart from /webhooks/{id} by the fixed segment.
	s.mux.Handle("GET /api/v1/webhooks", s.authenticated(s.handleListWebhooks))
	s.mux.Handle("POST /api/v1/webhooks", s.authenticated(s.handleCreateWebhook))
	s.mux.Handle("GET /api/v1/webhooks/deliveries", s.authenticated(s.handleListWebhookDeliveries))
	s.mux.Handle("POST /api/v1/webhooks/deliveries/{id}/retry", s.authenticated(s.handleRetryWebhookDelivery))
	s.mux.Handle("DELETE /api/v1/webhooks/{id}", s.authenticated(s.handleDeleteWebhook))
	s.mux.Handle("POST /api/v1/webhooks/{id}/test", s.authenticated(s.handleTestWebhook))
	s.mux.Handle("POST /api/v1/webhooks/{id}/rotate", s.authenticated(s.handleRotateWebhookSecret))
	s.mux.Handle("POST /api/v1/webhooks/{id}/pause", s.authenticated(s.handlePauseWebhook))
	s.mux.Handle("POST /api/v1/webhooks/{id}/resume", s.authenticated(s.handleResumeWebhook))
	// labels -- see detection.ParseLabelNameIn. Read open to every role,
	// write admin-only, the same split fingerprints and datasets draw.
	// SCIM 2.0 user provisioning for identity providers; see scim.go.
	s.mux.Handle("GET /scim/v2/ServiceProviderConfig", s.authenticated(s.handleSCIMServiceProviderConfig))
	s.mux.Handle("GET /scim/v2/ResourceTypes", s.authenticated(s.handleSCIMResourceTypes))
	s.mux.Handle("GET /scim/v2/Schemas", s.authenticated(s.handleSCIMSchemas))
	s.mux.Handle("GET /scim/v2/Users", s.authenticated(s.handleSCIMListUsers))
	s.mux.Handle("POST /scim/v2/Users", s.authenticated(s.handleSCIMCreateUser))
	s.mux.Handle("GET /scim/v2/Users/{id}", s.authenticated(s.handleSCIMGetUser))
	s.mux.Handle("PUT /scim/v2/Users/{id}", s.authenticated(s.handleSCIMReplaceUser))
	s.mux.Handle("PATCH /scim/v2/Users/{id}", s.authenticated(s.handleSCIMPatchUser))
	s.mux.Handle("DELETE /scim/v2/Users/{id}", s.authenticated(s.handleSCIMDeleteUser))
	// SCIM Groups; see scim_groups.go.
	s.mux.Handle("GET /scim/v2/Groups", s.authenticated(s.handleSCIMListGroups))
	s.mux.Handle("GET /api/v1/scim-groups", s.authenticated(s.handleConsoleSCIMGroups))
	s.mux.Handle("POST /scim/v2/Groups", s.authenticated(s.handleSCIMCreateGroup))
	s.mux.Handle("GET /scim/v2/Groups/{id}", s.authenticated(s.handleSCIMGetGroup))
	s.mux.Handle("PUT /scim/v2/Groups/{id}", s.authenticated(s.handleSCIMReplaceGroup))
	s.mux.Handle("PATCH /scim/v2/Groups/{id}", s.authenticated(s.handleSCIMPatchGroup))
	s.mux.Handle("DELETE /scim/v2/Groups/{id}", s.authenticated(s.handleSCIMDeleteGroup))

	// Fine-grained RBAC: the permission catalogue, tenant-defined roles and
	// their assignments; see rbac.go.
	s.mux.Handle("GET /api/v1/rbac/permissions", s.authenticated(s.handleListPermissions))
	s.mux.Handle("GET /api/v1/rbac/roles", s.authenticated(s.handleListRBACRoles))
	s.mux.Handle("POST /api/v1/rbac/roles", s.authenticated(s.handleCreateRBACRole))
	s.mux.Handle("PUT /api/v1/rbac/roles/{name}", s.authenticated(s.handleUpdateRBACRole))
	s.mux.Handle("DELETE /api/v1/rbac/roles/{name}", s.authenticated(s.handleDeleteRBACRole))
	s.mux.Handle("GET /api/v1/rbac/users/{id}/roles", s.authenticated(s.handleGetUserRBACRoles))
	s.mux.Handle("PUT /api/v1/rbac/users/{id}/roles", s.authenticated(s.handleSetUserRBACRoles))
	// Two-person change approval (changeapprovals.go) and break-glass
	// elevation (breakglass.go). The fixed "settings" segment is kept apart
	// from /{id}/... by the mux.
	s.mux.Handle("GET /api/v1/change-approvals", s.authenticated(s.handleListChangeApprovals))
	s.mux.Handle("GET /api/v1/change-approvals/settings", s.authenticated(s.handleGetChangeSettings))
	s.mux.Handle("PUT /api/v1/change-approvals/settings", s.authenticated(s.handlePutChangeSettings))
	s.mux.Handle("POST /api/v1/change-approvals/{id}/approve", s.authenticated(s.handleApproveChange))
	s.mux.Handle("POST /api/v1/change-approvals/{id}/deny", s.authenticated(s.handleDenyChange))
	s.mux.Handle("POST /api/v1/change-approvals/{id}/cancel", s.authenticated(s.handleCancelChange))
	s.mux.Handle("POST /api/v1/break-glass", s.authenticated(s.handleActivateBreakGlass))
	s.mux.Handle("GET /api/v1/break-glass", s.authenticated(s.handleListBreakGlass))
	s.mux.Handle("POST /api/v1/break-glass/{id}/revoke", s.authenticated(s.handleRevokeBreakGlass))

	// An organisation's own detectors; see custom_detectors.go.
	s.mux.Handle("GET /api/v1/detectors/custom", s.authenticated(s.handleListCustomDetectors))
	s.mux.Handle("PUT /api/v1/detectors/custom", s.authenticated(s.handlePutCustomDetector))
	s.mux.Handle("POST /api/v1/detectors/custom/try", s.authenticated(s.handleTryCustomDetector))
	s.mux.Handle("DELETE /api/v1/detectors/custom/{slug}", s.authenticated(s.handleDeleteCustomDetector))
	s.mux.Handle("GET /api/v1/labels", s.authenticated(s.handleListLabels))
	s.mux.Handle("POST /api/v1/labels", s.authenticated(s.handlePutLabel))
	s.mux.Handle("DELETE /api/v1/labels/{name}", s.authenticated(s.handleDeleteLabel))
	s.mux.Handle("GET /api/v1/labels/vendor-maps", s.authenticated(s.handleListLabelVendorMaps))
	s.mux.Handle("PUT /api/v1/labels/vendor-maps", s.authenticated(s.handlePutLabelVendorMap))
	s.mux.Handle("DELETE /api/v1/labels/vendor-maps/{vendor}/{id}", s.authenticated(s.handleDeleteLabelVendorMap))

	// Named destination groups; see destination_groups.go.
	s.mux.Handle("GET /api/v1/destination-groups", s.authenticated(s.handleListDestinationGroups))
	s.mux.Handle("POST /api/v1/destination-groups", s.authenticated(s.handleCreateDestinationGroup))
	s.mux.Handle("PUT /api/v1/destination-groups/{slug}", s.authenticated(s.handleUpdateDestinationGroup))
	s.mux.Handle("DELETE /api/v1/destination-groups/{slug}", s.authenticated(s.handleDeleteDestinationGroup))
	// The URL tester: which groups match a pasted URL, the endpoint's own matcher.
	s.mux.Handle("GET /api/v1/destination-groups/test", s.authenticated(s.handleTestDestinationURL))

	// SIEM forwarding. Admin-only except for the read: this is the one setting
	// that makes the control plane connect outward to a tenant-supplied URL.
	// Compliance Center. Read-only, and open to the auditor role: reading this
	// page is that role's entire purpose.
	s.mux.Handle("GET /api/v1/compliance", s.authenticated(s.handleComplianceStatus))
	s.mux.Handle("GET /api/v1/compliance/gaps", s.authenticated(s.handleComplianceGaps))
	s.mux.Handle("GET /api/v1/compliance/export.csv", s.authenticated(s.handleComplianceExport))
	s.mux.Handle("GET /api/v1/compliance/export.pdf", s.authenticated(s.handleComplianceExportPDF))
	s.mux.Handle("GET /api/v1/compliance/gaps/export.csv", s.authenticated(s.handleComplianceGapsExport))
	s.mux.Handle("GET /api/v1/compliance/history", s.authenticated(s.handleComplianceHistory))
	s.mux.Handle("GET /api/v1/compliance/snapshots/{date}", s.authenticated(s.handleComplianceSnapshot))
	s.mux.Handle("POST /api/v1/compliance/snapshots", s.authenticated(s.handleTakeComplianceSnapshot))
	// A data-subject access request: everything the tenant's database holds

	// Account lifecycle (account.go). The state every role may read; the
	// platform operations, unauthenticated routes guarded by the platform
	// token rather than a principal; and the SSO break-glass path, whose
	// recovery endpoint is a sign-in and whose fallback needs the session it
	// issued. Agent check-in and ingest are in internal/server/agentapi and
	// never consult any of this.
	s.mux.Handle("GET /api/v1/account", s.authenticated(s.handleGetAccount))
	s.mux.HandleFunc("POST /api/v1/account/suspend", s.handlePlatformSuspend)
	s.mux.HandleFunc("POST /api/v1/account/unsuspend", s.handlePlatformUnsuspend)
	s.mux.HandleFunc("POST /api/v1/account/payment-failed", s.handlePlatformPaymentFailed)
	s.mux.HandleFunc("POST /api/v1/account/payment-recovered", s.handlePlatformPaymentRecovered)
	s.mux.HandleFunc("POST /api/v1/auth/recovery", s.handleRecovery)
	s.mux.Handle("POST /api/v1/auth/oidc/fallback", s.authenticated(s.handleOIDCFallback))

	// The superadmin plane (platform.go). Like the /api/v1/account/* platform
	// operations above, these are NOT s.authenticated: they carry no tenant
	// session and are registered with HandleFunc so each handler calls
	// s.platformAuthorized(w, r) first, checking the shared -platform-admin-token
	// (X-Platform-Token) behind the same per-source throttle. They are platform
	// acts -- a superadmin controlling feature access, pricing, tenant lifecycle
	// and a global kill switch across every tenant -- never a tenant console
	// role, and every success is recorded on the deployment-wide platform_audit
	// chain (0073), distinct from any tenant's own audit log.
	s.mux.HandleFunc("GET /api/v1/platform/features", s.handlePlatformListFeatures)
	s.mux.HandleFunc("PUT /api/v1/platform/features/{product}/{feature}", s.handlePlatformPutFeature)
	s.mux.HandleFunc("DELETE /api/v1/platform/features/{product}/{feature}", s.handlePlatformDeleteFeature)
	s.mux.HandleFunc("POST /api/v1/platform/entitlements/grant", s.handlePlatformGrantEntitlement)
	s.mux.HandleFunc("POST /api/v1/platform/entitlements/revoke", s.handlePlatformRevokeEntitlement)
	s.mux.HandleFunc("PUT /api/v1/platform/entitlements/seats", s.handlePlatformSetSeats)
	s.mux.HandleFunc("POST /api/v1/platform/tenants", s.handlePlatformCreateTenant)
	// Data-residency pin (0088): where a tenant's objects may live.
	s.mux.HandleFunc("GET /api/v1/platform/residency", s.handlePlatformListResidency)
	s.mux.HandleFunc("PUT /api/v1/platform/residency", s.handlePlatformSetResidency)
	// Platform spend read (the 0087 ledger, for the operator).
	s.mux.HandleFunc("GET /api/v1/platform/cost", s.handlePlatformCost)
	s.mux.HandleFunc("GET /api/v1/platform/kill-switch", s.handlePlatformListKillSwitches)
	s.mux.HandleFunc("POST /api/v1/platform/kill-switch", s.handlePlatformSetKillSwitch)
	s.mux.HandleFunc("DELETE /api/v1/platform/kill-switch", s.handlePlatformClearKillSwitch)
	s.mux.HandleFunc("GET /api/v1/platform/audit", s.handlePlatformListAudit)
	// The operator's own sign-in (operators.go), and the workspace list and
	// per-workspace controls the operator console is built on. Sign-in is open
	// to anyone -- it answers every address alike -- everything else goes
	// through s.platformAuthorized like the rest of this plane.
	s.mux.HandleFunc("POST /api/v1/platform/auth/request", s.handleOperatorRequestCode)
	s.mux.HandleFunc("POST /api/v1/platform/auth/verify", s.handleOperatorVerifyCode)
	s.mux.HandleFunc("GET /api/v1/platform/auth/me", s.handleOperatorMe)
	s.mux.HandleFunc("POST /api/v1/platform/auth/logout", s.handleOperatorSignOut)
	s.mux.HandleFunc("GET /api/v1/platform/tenants", s.handlePlatformListTenants)
	s.mux.HandleFunc("GET /api/v1/platform/tenants/{slug}", s.handlePlatformGetTenant)
	s.mux.HandleFunc("PUT /api/v1/platform/tenants/{slug}/plan", s.handlePlatformSetPlan)
	s.mux.HandleFunc("POST /api/v1/platform/tenants/{slug}/trial", s.handlePlatformExtendTrial)
	s.mux.HandleFunc("PUT /api/v1/platform/tenants/{slug}/pricing", s.handlePlatformSetPricing)
	s.mux.HandleFunc("DELETE /api/v1/platform/tenants/{slug}/pricing", s.handlePlatformClearPricing)
	s.mux.HandleFunc("POST /api/v1/platform/tenants/{slug}/enter", s.handlePlatformEnterTenant)
	s.mux.HandleFunc("POST /api/v1/platform/tenants/{slug}/partner", s.handlePlatformSetPartner)
	s.mux.HandleFunc("POST /api/v1/platform/tenants/{slug}/suspend", s.handlePlatformTenantSuspend)
	s.mux.HandleFunc("POST /api/v1/platform/tenants/{slug}/unsuspend", s.handlePlatformTenantUnsuspend)

	// Notifications. The /me/ routes are every role's own settings and
	// feed; workspace routing reaches channels other people read, so it is
	// admin-only inside the handlers.
	s.mux.Handle("GET /api/v1/me/notification-preferences", s.authenticated(s.handleGetNotificationPreferences))
	s.mux.Handle("PUT /api/v1/me/notification-preferences", s.authenticated(s.handleSetNotificationPreferences))
	s.mux.Handle("GET /api/v1/me/quiet-hours", s.authenticated(s.handleGetQuietHours))
	s.mux.Handle("PUT /api/v1/me/quiet-hours", s.authenticated(s.handleSetQuietHours))
	s.mux.Handle("POST /api/v1/me/notifications/test", s.authenticated(s.handleTestNotificationEmail))
	s.mux.Handle("GET /api/v1/me/notifications", s.authenticated(s.handleListNotifications))
	s.mux.Handle("POST /api/v1/me/notifications/read", s.authenticated(s.handleMarkNotificationsRead))
	s.mux.Handle("POST /api/v1/me/notifications/unread", s.authenticated(s.handleMarkNotificationsUnread))
	s.mux.Handle("POST /api/v1/me/notifications/{id}/acknowledge", s.authenticated(s.handleAcknowledgeNotification))
	s.mux.Handle("GET /api/v1/notification-routes", s.authenticated(s.handleListNotificationRoutes))
	s.mux.Handle("POST /api/v1/notification-routes", s.authenticated(s.handleCreateNotificationRoute))
	s.mux.Handle("PUT /api/v1/notification-routes/{id}", s.authenticated(s.handleUpdateNotificationRouteEvents))
	s.mux.Handle("DELETE /api/v1/notification-routes/{id}", s.authenticated(s.handleDeleteNotificationRoute))
	s.mux.Handle("POST /api/v1/notification-routes/{id}/test", s.authenticated(s.handleTestNotificationRoute))
	s.mux.Handle("POST /api/v1/notification-routes/{id}/pause", s.authenticated(s.handlePauseNotificationRoute))
	s.mux.Handle("POST /api/v1/notification-routes/{id}/resume", s.authenticated(s.handleResumeNotificationRoute))
	s.mux.Handle("GET /api/v1/notifications/deliveries", s.authenticated(s.handleListNotificationDeliveries))
	// about one person. POST because the identifier is PII that does not
	// belong in a URL -- see the handler.
	s.mux.Handle("POST /api/v1/dsar/export", s.authenticated(s.handleDSARExport))
	s.mux.Handle("POST /api/v1/dsar/erase", s.authenticated(s.handleDSARErase))
	s.mux.Handle("POST /api/v1/dsar/summary.txt", s.authenticated(s.handleDSARSummary))

	// Compliance report packs (reportpacks.go): one PDF per framework for a
	// period, on demand or on a schedule. Read and generated by the governance
	// readers (owner, admin, auditor); schedules, which email documents out of
	// the product, are written by owners and admins only.
	s.mux.Handle("GET /api/v1/report-packs/frameworks", s.authenticated(s.handleReportPackFrameworks))
	s.mux.Handle("GET /api/v1/report-packs", s.authenticated(s.handleListReportPacks))
	s.mux.Handle("POST /api/v1/report-packs", s.authenticated(s.handleGenerateReportPacks))
	s.mux.Handle("GET /api/v1/report-packs/{id}/pdf", s.authenticated(s.handleReportPackPDF))
	s.mux.Handle("GET /api/v1/report-schedules", s.authenticated(s.handleListReportSchedules))
	s.mux.Handle("POST /api/v1/report-schedules", s.authenticated(s.handleCreateReportSchedule))
	s.mux.Handle("PUT /api/v1/report-schedules/{id}", s.authenticated(s.handleUpdateReportSchedule))
	s.mux.Handle("DELETE /api/v1/report-schedules/{id}", s.authenticated(s.handleDeleteReportSchedule))
	s.mux.Handle("POST /api/v1/report-schedules/{id}/run", s.authenticated(s.handleRunReportSchedule))

	// Reports (PRD 19): see reports.go. Reading, running and exporting
	// reports, and saving one's own, need export.read (owner, admin,
	// auditor); schedules, share links and revoking them, which send a
	// report out of the product, are owners' and admins' too. The public
	// link path is redeemed without a session: the token is the credential.
	s.mux.Handle("GET /api/v1/reports/catalog", s.authenticated(s.handleReportsCatalog))
	s.mux.Handle("POST /api/v1/reports/run", s.authenticated(s.handleRunReport))
	s.mux.Handle("POST /api/v1/reports/export", s.authenticated(s.handleExportReport))
	s.mux.Handle("GET /api/v1/reports/builtin/{id}/export", s.authenticated(s.handleExportBuiltinReport))
	s.mux.Handle("GET /api/v1/reports/saved", s.authenticated(s.handleListSavedReports))
	s.mux.Handle("POST /api/v1/reports/saved", s.authenticated(s.handleCreateSavedReport))
	s.mux.Handle("GET /api/v1/reports/saved/{id}", s.authenticated(s.handleGetSavedReport))
	s.mux.Handle("PUT /api/v1/reports/saved/{id}", s.authenticated(s.handleUpdateSavedReport))
	s.mux.Handle("DELETE /api/v1/reports/saved/{id}", s.authenticated(s.handleDeleteSavedReport))
	s.mux.Handle("POST /api/v1/reports/saved/{id}/run", s.authenticated(s.handleRunSavedReport))
	s.mux.Handle("GET /api/v1/reports/saved/{id}/export", s.authenticated(s.handleExportSavedReport))
	s.mux.Handle("POST /api/v1/reports/saved/{id}/share", s.authenticated(s.handleShareSavedReport))
	s.mux.Handle("GET /api/v1/reports/files", s.authenticated(s.handleListReportFiles))
	s.mux.Handle("GET /api/v1/reports/files/{id}", s.authenticated(s.handleDownloadReportFile))
	s.mux.Handle("GET /api/v1/reports/links", s.authenticated(s.handleListReportLinks))
	s.mux.Handle("POST /api/v1/reports/links/{id}/revoke", s.authenticated(s.handleRevokeReportLink))
	s.mux.Handle("GET /api/v1/reports/schedules", s.authenticated(s.handleListSavedReportSchedules))
	s.mux.Handle("POST /api/v1/reports/schedules", s.authenticated(s.handleCreateSavedReportSchedule))
	s.mux.Handle("PUT /api/v1/reports/schedules/{id}", s.authenticated(s.handleUpdateSavedReportSchedule))
	s.mux.Handle("DELETE /api/v1/reports/schedules/{id}", s.authenticated(s.handleDeleteSavedReportSchedule))
	s.mux.Handle("POST /api/v1/reports/schedules/{id}/run", s.authenticated(s.handleRunSavedReportSchedule))
	s.mux.HandleFunc("GET "+reports.LinkPath+"{token}", s.handleRedeemReportLink)

	// The employee transparency notice (notice.go). The settings are an
	// administrator's; the page itself is public, by workspace slug, with no
	// session -- employees read it without a console account.
	s.mux.Handle("GET /api/v1/notice", s.authenticated(s.handleGetNotice))
	s.mux.Handle("PUT /api/v1/notice", s.authenticated(s.handleSetNotice))
	s.mux.HandleFunc("GET /notice/{slug}", s.handlePublicNotice)

	// Billing and plan. Reads are open to the auditor role the same way the
	// Compliance Center is: what the workspace pays for is a governance
	// fact. Changing the plan or cancelling is the owner's alone; seats and
	// invoice details are an admin's. See billing.go.
	s.mux.Handle("GET /api/v1/billing", s.authenticated(s.handleGetBilling))
	s.mux.Handle("POST /api/v1/billing/plan", s.authenticated(s.handleChangePlan))
	s.mux.Handle("POST /api/v1/billing/seats", s.authenticated(s.handleAddSeats))
	s.mux.Handle("POST /api/v1/billing/cancel", s.authenticated(s.handleCancel))

	// The public status page. The read is unauthenticated and carries no
	// tenant data; the incident writes are guarded by the platform-level
	// -status-admin-token rather than a console role -- see status.go.
	s.mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	// The same data as server-rendered HTML. Under /public/, not /status,
	// because the console SPA may own /status; see status_page.go.
	s.mux.HandleFunc("GET /public/status", s.handleStatusPage)
	s.mux.HandleFunc("POST /api/v1/status/incidents", s.handleCreateStatusIncident)
	s.mux.HandleFunc("POST /api/v1/status/incidents/{id}/updates", s.handleAddStatusUpdate)
	s.mux.HandleFunc("POST /api/v1/status/incidents/{id}/postmortem", s.handleStatusPostmortem)
	// The public trust page: static, operator-maintained data, no tenant
	// data, no database. Each advisory has a permanent address. See trust.go.
	s.mux.HandleFunc("GET /api/v1/trust", s.handleTrust)
	s.mux.HandleFunc("GET /public/trust", s.handleTrustPage)
	s.mux.HandleFunc("GET /public/trust/advisories/{id}", s.handleTrustAdvisoryPage)

	// Release notes for the "What changed" panel, and each person's own
	// reading position. Every role: what changed is news for whoever uses it.
	s.mux.Handle("GET /api/v1/releases", s.authenticated(s.handleListReleases))
	s.mux.Handle("GET /api/v1/me/releases/seen", s.authenticated(s.handleGetReleasesSeen))
	s.mux.Handle("POST /api/v1/me/releases/seen", s.authenticated(s.handleSetReleasesSeen))
	s.mux.Handle("POST /api/v1/billing/keep", s.authenticated(s.handleKeep))
	s.mux.Handle("PUT /api/v1/billing/details", s.authenticated(s.handlePutBillingDetails))
	s.mux.Handle("GET /api/v1/billing/invoices", s.authenticated(s.handleListInvoices))
	s.mux.Handle("GET /api/v1/billing/invoices.csv", s.authenticated(s.handleInvoicesCSV))
	// The provider side of the ledger: the callback a payment processor
	// posts to and the summary the dashboards read. The webhook is
	// unauthenticated by design -- the gateway's signature is its
	// credential, for the reason billingwebhook.go gives -- and the summary
	// reads like the ledger itself, so an auditor may read it.
	s.mux.HandleFunc("POST /api/v1/billing/webhook", s.handleBillingWebhook)
	s.mux.Handle("GET /api/v1/billing/summary", s.authenticated(s.handleGetBillingSummary))
	// Usage and quotas. Readable by every role, auditors included: how much
	// of the installation is in use is a fact about it, not about any one
	// tenant's data (see handleGetUsage).
	s.mux.Handle("GET /api/v1/usage", s.authenticated(s.handleGetUsage))
	s.mux.Handle("GET /api/v1/usage/export", s.authenticated(s.handleExportUsage))
	// First-run onboarding: the welcome checklist, derived from state the
	// tenant already has, and a per-user "not now". Readable by every role;
	// see the handler.
	s.mux.Handle("GET /api/v1/onboarding", s.authenticated(s.handleGetOnboarding))
	s.mux.Handle("POST /api/v1/onboarding/dismiss", s.authenticated(s.handleDismissOnboarding))
	s.mux.Handle("POST /api/v1/onboarding/restore", s.authenticated(s.handleRestoreOnboarding))
	// Retention. The read is open for the same reason the Compliance Center is:
	// how long this product keeps a tenant's data is the auditor's question.
	// Changing it destroys evidence, so the write is admin-only and audited.
	s.mux.Handle("GET /api/v1/retention", s.authenticated(s.handleGetRetention))
	s.mux.Handle("PUT /api/v1/retention", s.authenticated(s.handleSetRetention))
	s.mux.Handle("POST /api/v1/retention/impact", s.authenticated(s.handleRetentionImpact))
	// Legal holds: the owner switch that freezes (and later unfreezes) the
	// deletion of a tenant's incidents. Reading is open, like the windows;
	// changing it is owner-only and step-up-gated, as the handler says.
	s.mux.Handle("GET /api/v1/retention/legal-hold", s.authenticated(s.handleGetLegalHold))
	s.mux.Handle("PUT /api/v1/retention/legal-hold", s.authenticated(s.handleSetLegalHold))
	s.mux.Handle("DELETE /api/v1/retention/legal-hold", s.authenticated(s.handleReleaseLegalHold))
	// Vendor support access: the owner's time-boxed grant that lets a
	// platform operator enter this workspace. Reading is open, like the
	// legal hold; granting and revoking are owner-only and step-up-gated.
	s.mux.Handle("GET /api/v1/support-access", s.authenticated(s.handleGetSupportAccess))
	s.mux.Handle("PUT /api/v1/support-access", s.authenticated(s.handleGrantSupportAccess))
	s.mux.Handle("DELETE /api/v1/support-access", s.authenticated(s.handleRevokeSupportAccess))
	s.mux.Handle("POST /api/v1/support-access/notice/dismiss", s.authenticated(s.handleDismissSupportAccessNotice))

	// The optional log lake (-lake-enabled). Always registered so a disabled
	// lake answers a clear 404 from the handler rather than the mux's generic
	// one; the role rule (owner, admin, auditor) is in lake.go.
	s.mux.Handle("GET /api/v1/lake/events", s.authenticated(s.handleLakeEvents))
	s.mux.Handle("GET /api/v1/lake/export", s.authenticated(s.handleLakeExport))

	// What the risk scorer's off-hours factor is evaluated against. Readable
	// by every role for the same reason retention is: it explains a number
	// on a page an analyst or auditor already reads.
	s.mux.Handle("GET /api/v1/working-hours", s.authenticated(s.handleGetWorkingHours))
	s.mux.Handle("PUT /api/v1/working-hours", s.authenticated(s.handleSetWorkingHours))
	s.mux.Handle("GET /api/v1/risk-ticket-threshold", s.authenticated(s.handleGetRiskTicketThreshold))
	s.mux.Handle("PUT /api/v1/risk-ticket-threshold", s.authenticated(s.handleSetRiskTicketThreshold))
	s.mux.Handle("GET /api/v1/privileged-users", s.authenticated(s.handleGetPrivilegedUsers))
	s.mux.Handle("PUT /api/v1/privileged-users", s.authenticated(s.handleSetPrivilegedUsers))
	s.mux.Handle("GET /api/v1/incident-sla", s.authenticated(s.handleGetIncidentSLA))
	s.mux.Handle("PUT /api/v1/incident-sla", s.authenticated(s.handlePutIncidentSLA))
	s.mux.Handle("GET /api/v1/escalation-contacts", s.authenticated(s.handleGetEscalationContacts))
	s.mux.Handle("PUT /api/v1/escalation-contacts", s.authenticated(s.handleSetEscalationContacts))

	// Members and roles: the write side of GET /api/v1/users, and the
	// invitations that bring a new member in through the email-code sign-in.
	// See members.go for the four rules every one of these shares.
	s.mux.Handle("PATCH /api/v1/users/{id}", s.authenticated(s.handleChangeRole))
	s.mux.Handle("PUT /api/v1/users/{id}/evidence-access", s.authenticated(s.handleSetEvidenceAccess))
	s.mux.Handle("POST /api/v1/users/{id}/suspend", s.authenticated(s.handleSuspendUser))
	s.mux.Handle("POST /api/v1/users/{id}/reinstate", s.authenticated(s.handleReinstateUser))
	s.mux.Handle("DELETE /api/v1/users/{id}", s.authenticated(s.handleRemoveUser))
	s.mux.Handle("POST /api/v1/users/{id}/sessions/revoke", s.authenticated(s.handleRevokeUserSessions))
	s.mux.Handle("POST /api/v1/invitations", s.authenticated(s.handleCreateInvitations))
	s.mux.Handle("GET /api/v1/invitations", s.authenticated(s.handleListInvitations))
	s.mux.Handle("POST /api/v1/invitations/{id}/resend", s.authenticated(s.handleResendInvitation))
	s.mux.Handle("DELETE /api/v1/invitations/{id}", s.authenticated(s.handleRevokeInvitation))

	s.mux.Handle("GET /api/v1/siem", s.authenticated(s.handleListSIEMDestinations))
	s.mux.Handle("PUT /api/v1/siem", s.authenticated(s.handlePutSIEMDestination))
	s.mux.Handle("POST /api/v1/siem/{name}/test", s.authenticated(s.handleTestSIEMDestination))
	s.mux.Handle("DELETE /api/v1/siem/{name}", s.authenticated(s.handleDeleteSIEMDestination))
	// The receiving half: a SIEM or SOAR posting back (siem_inbound.go).
	s.mux.Handle("POST /api/v1/siem-inbound/{name}", s.authenticated(s.handleSIEMInbound))

	s.mux.Handle("GET /api/v1/ticketing", s.authenticated(s.handleListTicketingDestinations))
	s.mux.Handle("PUT /api/v1/ticketing", s.authenticated(s.handlePutTicketingDestination))
	s.mux.Handle("DELETE /api/v1/ticketing/{name}", s.authenticated(s.handleDeleteTicketingDestination))
	s.mux.Handle("POST /api/v1/ticketing/{name}/test", s.authenticated(s.handleTestTicketingDestination))
	// Playbooks, clean-up tasks and the owner's no-account link (integrations.go).
	s.integrationRoutes()

	// Approval workflow engine (PRD 17): policies, the unified inbox, native
	// requests, resubmission and the emergency override (approvalflow.go).
	s.approvalFlowRoutes()

	// Automation workflows (PRD 18): scheduled and event-driven workflows of
	// catalogue actions with R0-R4 risk levels (workflows.go).
	s.mux.Handle("GET /api/v1/workflows/catalogue", s.authenticated(s.handleWorkflowCatalogue))
	s.mux.Handle("GET /api/v1/workflows", s.authenticated(s.handleListWorkflows))
	s.mux.Handle("POST /api/v1/workflows", s.authenticated(s.handleCreateWorkflow))
	s.mux.Handle("GET /api/v1/workflows/{id}", s.authenticated(s.handleGetWorkflow))
	s.mux.Handle("DELETE /api/v1/workflows/{id}", s.authenticated(s.handleDeleteWorkflow))
	s.mux.Handle("POST /api/v1/workflows/{id}/versions", s.authenticated(s.handleWorkflowVersion))
	s.mux.Handle("POST /api/v1/workflows/{id}/enable", s.authenticated(s.handleEnableWorkflow))
	s.mux.Handle("POST /api/v1/workflows/{id}/disable", s.authenticated(s.handleDisableWorkflow))
	s.mux.Handle("POST /api/v1/workflows/{id}/dry-run", s.authenticated(s.handleWorkflowDryRun))
	s.mux.Handle("POST /api/v1/workflows/{id}/run", s.authenticated(s.handleRunWorkflow))
	s.mux.Handle("POST /api/v1/workflows/{id}/versions/{version}/preauthorise", s.authenticated(s.handlePreauthoriseWorkflow))
	s.mux.Handle("GET /api/v1/workflow-runs", s.authenticated(s.handleListWorkflowRuns))
	s.mux.Handle("GET /api/v1/workflow-runs/{id}", s.authenticated(s.handleGetWorkflowRun))

	// The console's command palette: one lookup across devices, users,
	// incidents, policies and datasets. Every role, scoped inside the handler.
	s.mux.Handle("GET /api/v1/search", s.authenticated(s.handleSearch))

	// Security controls: tamper protection, uninstall codes, rotate-all.
	s.tamperRoutes()

	// Policy context, conflict analysis and the classification lifecycle
	// (policy_context.go, classification.go).
	s.policyContextRoutes()

	// IT operations: capability switches, isolation, retrieval, FIM (itops.go).
	s.itopsRoutes()

	// Identity: SAML, passkeys, second factors, sign-in rules (identity.go).
	s.identityRoutes()

	// Risk-adaptive DLP: watchlist and stricter-on-repeat (adaptive.go).
	s.adaptiveRoutes()

	// Remote connect: helping a user at a device, with consent (remote.go).
	s.remoteRoutes()

	// --- gaps-p2 ---
	// Incidents and events: the single-incident read with its timeline,
	// grouped and totalled events, the CSV export and "Not sensitive?"
	// (gaps_p2.go).
	s.registerGapsP2()

	// --- gaps-p6 ---
	// Data types (built-in identifier switch, stats, sample tester),
	// destination stats, removable media seen, data flow CSV (gaps_p6.go).
	s.gapsP6Routes()

	// --- gaps-p3 ---
	// Requests (expiry settings), verified email domains (gaps_p3.go).
	s.mux.Handle("GET /api/v1/approvals/settings", s.authenticated(s.handleGetApprovalSettings))
	s.mux.Handle("PUT /api/v1/approvals/settings", s.authenticated(s.handlePutApprovalSettings))
	s.mux.Handle("GET /api/v1/domains", s.authenticated(s.handleListDomains))
	s.mux.Handle("POST /api/v1/domains", s.authenticated(s.handleAddDomain))
	s.mux.Handle("POST /api/v1/domains/{id}/verify", s.authenticated(s.handleVerifyDomain))
	s.mux.Handle("DELETE /api/v1/domains/{id}", s.authenticated(s.handleDeleteDomain))
	s.mux.Handle("PUT /api/v1/domains/{id}/netbios", s.authenticated(s.handleSetDomainNetBIOS))

	// --- gaps-p4 ---
	// Employee self-service: own devices and requests, the policies that
	// apply to me, the notice in other languages (selfservice.go).
	s.selfServiceRoutes()

	// --- gaps-p9 ---
	// Admin extras from the mockups (gaps_p9_*.go): break-glass review and
	// change counts (GC7), API usage (GC9), billing next invoice and invoice
	// PDFs (GC11), workspace extras (GC12) and integration detail (GC8).
	s.mux.Handle("GET /api/v1/break-glass/activity", s.authenticated(s.handleBreakGlassActivity))
	s.mux.Handle("POST /api/v1/break-glass/{id}/review", s.authenticated(s.handleReviewBreakGlass))
	s.mux.Handle("GET /api/v1/api-keys/usage", s.authenticated(s.handleAPIKeyUsage))
	s.mux.Handle("GET /api/v1/billing/invoices/{id}/pdf", s.authenticated(s.handleInvoicePDF))
	s.mux.Handle("GET /api/v1/workspace/profile", s.authenticated(s.handleGetWorkspaceProfile))
	s.mux.Handle("PUT /api/v1/workspace/profile", s.authenticated(s.handlePutWorkspaceProfile))
	s.mux.Handle("POST /api/v1/workspaces", s.authenticated(s.handleCreateWorkspace))
	s.mux.Handle("GET /api/v1/siem/delivery", s.authenticated(s.handleSIEMDelivery))
	s.mux.Handle("POST /api/v1/siem/test-all", s.authenticated(s.handleTestAllSIEM))
	s.mux.Handle("PUT /api/v1/ticketing/{name}/options", s.authenticated(s.handlePutTicketingOptions))

	// --- gaps-p1 ---
	// Overview and shell (overview_p1.go): the posture score with last
	// week's, where data tried to go, and what each OS can block. Reads,
	// every role, scoped inside the handlers.
	s.mux.Handle("GET /api/v1/posture", s.authenticated(s.handlePosture))
	s.mux.Handle("GET /api/v1/destinations/top", s.authenticated(s.handleTopDestinations))
	s.mux.Handle("GET /api/v1/enforcement/by-os", s.authenticated(s.handleEnforcementByOS))
	// G4, people with the most risk: the incident-reading roles only, under
	// the caller's pseudonym view.
	s.mux.Handle("GET /api/v1/people/risk", s.authenticated(s.handlePeopleRisk))

	// --- gaps-p5 ---
	// Policies, editor, templates and rollout (gaps_p5_*.go).
	s.mux.Handle("GET /api/v1/policies/summary", s.authenticated(s.handlePolicySummary))
	s.mux.Handle("POST /api/v1/policies/{id}/discard-draft", s.authenticated(s.handleDiscardPolicyDraft))
	s.mux.Handle("GET /api/v1/policy-templates/in-use", s.authenticated(s.handlePolicyTemplateUses))
	s.mux.Handle("GET /api/v1/directory-groups", s.authenticated(s.handleDirectoryGroups))
	s.mux.Handle("GET /api/v1/rollouts/history", s.authenticated(s.handleRolloutHistory))
	s.mux.Handle("GET /api/v1/rollouts/gates", s.authenticated(s.handleRingGates))
	s.mux.Handle("PUT /api/v1/rollouts/gates/{ring}", s.authenticated(s.handleSetRingGate))
	s.mux.Handle("GET /api/v1/rollouts/{id}/devices", s.authenticated(s.handleRolloutDevices))

	// --- gaps-p7 ---
	// Fleet: device facts, device group, install on one device, patch
	// rescan, software catalogue, FIM watched paths and review (fleet.go).
	s.fleetRoutes()

	// --- gaps-p8 ---
	// Remote & Govern extras: audit enrichment, remote notes and actions,
	// compliance owners and evidence, report-pack formats, agent security
	// detail, approval breadth, retention extras (p8_*.go).
	s.p8Routes()

	// --- PRD 39, 40, 4/5 ---
	// Discovery remediation, the self-service portal's requests, and
	// insider-risk indicators (remediation.go, servicerequests.go,
	// insiderrisk.go).
	s.remediationRoutes()
	s.serviceRequestRoutes()
	s.insiderRiskRoutes()
}

// authenticated wraps a handler so it only runs with a valid principal.
func (s *Server) authenticated(h http.HandlerFunc) http.Handler {
	return s.authenticate(h)
}

// signInSlug is the tenant slug a sign-in request means, from what was typed
// in its Organisation field: the slug itself in any letter case, the
// workspace's name ("QA Operator Demo" for qa-operator-demo), or -- when the
// field is empty -- the sole tenant of a private deployment. See
// store.ResolveTenantSlug for the rules.
//
// Input that resolves to no tenant comes back trimmed but otherwise unchanged,
// so every lookup after this one fails exactly as it did before and the
// endpoints keep answering the same way for a real organisation and a made-up
// one.
func (s *Server) signInSlug(ctx context.Context, typed string) string {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return s.soleTenantSlug(ctx)
	}
	slug, err := s.db.ResolveTenantSlug(ctx, typed, slugifySignup(typed))
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("could not resolve the organisation on a sign-in request", "err", err)
		}
		return typed
	}
	return slug
}

// soleTenantSlug is the organisation a sign-in request means when it names none.
//
// Only the private edition has one to offer. In the multi-tenant service the
// sign-in page must ask, even while there is a single customer, because the
// answer would otherwise change the day a second one signs up.
func (s *Server) soleTenantSlug(ctx context.Context) string {
	if !s.singleTenant {
		return ""
	}
	slug, err := s.db.SoleTenantSlug(ctx)
	if err != nil {
		return ""
	}
	return slug
}

// SetCloudReader replaces the discovery source reader. Tests only.
func (s *Server) SetCloudReader(r *cloud.Reader) { s.cloudReader = r }
