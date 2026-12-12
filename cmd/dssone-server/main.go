// Command dssone-server is the control plane: API, event ingest, and policy
// distribution.
//
// The API and ingest tiers are separate deployments of this binary, selected by
// -role, so they scale independently: a console outage must not stop ingestion,
// and an ingest backlog must not make the console unusable.
//
// The console and agent surfaces are two listeners. They are separate because
// they authenticate differently: the console port authenticates humans through
// an identity provider, and the agent port authenticates endpoints with client
// certificates. On one listener, one of those would have to be optional on
// every route.
//
// -role selects which surfaces this process runs: api (console only), ingest
// (the agent mTLS listener and the event pipeline), or combined (both, the
// single-box default). See role.go.
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"github.com/dataspace-security/dssone/internal/server/jobs"
	"github.com/dataspace-security/dssone/internal/server/logring"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/accuracy"
	"github.com/dataspace-security/dssone/internal/server/activity"
	"github.com/dataspace-security/dssone/internal/server/agentapi"
	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/auditexport"
	"github.com/dataspace-security/dssone/internal/server/auth"
	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/backup"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/billing/providers"
	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/dataset"
	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/edition"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	fingerprintsvc "github.com/dataspace-security/dssone/internal/server/fingerprint"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/insights"
	"github.com/dataspace-security/dssone/internal/server/integrations"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/kms"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/maintenance"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/oidc"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/preflight"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/reports"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/simulate"
	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/supervise"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/telemetry"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Stamped at link time by scripts/build-release.sh. A binary that cannot say
// which source it came from is not much use in an incident.
var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

type config struct {
	role      string
	tenancy   string
	addr      string
	agentAddr string
	// agentURL is the public name endpoints are told to reach. Not derivable
	// from agentAddr: behind NAT, a load balancer, or split-horizon DNS the
	// bind address and the reachable address are different strings.
	agentURL string
	// agentDistDir is a directory of agent binaries and the SHA256SUMS that
	// lists them. When set, the console origin also serves the one-line agent
	// installer (internal/server/api/agentdist.go) and the Enrollment page shows it.
	agentDistDir string
	// minAgentVersion is the platform-wide minimum supported agent version:
	// agents below it are told to update on every heartbeat and shown as
	// unsupported in every tenant's coverage. A tenant may require a newer
	// one, never an older one (internal/agentversion).
	minAgentVersion string
	agentCert       string
	agentKey        string
	// agentCertPEM and agentKeyPEM are the same pair as PEM text, for a host
	// with no filesystem to mount (Temps). Environment only, never flags: a
	// private key must not sit on a command line. See agentlistener.go.
	agentCertPEM string
	agentKeyPEM  string
	migrate      bool
	// verify runs the preflight checks and exits. Separate from -migrate because
	// the question it answers -- can this process read what is in here -- is the
	// one an operator has after a restore, before anything reconnects.
	verify bool
	// rekey re-seals every secret from DLP_CA_KEK to DLP_CA_KEK_NEXT and exits.
	// The control plane must be stopped: a running replica holds the old key and
	// would keep sealing new rows with it.
	rekey bool
	// rotatePatchKey mints a new patch signing key, signs a rotation document
	// with the old one and exits; see runRotatePatchKey and
	// docs/runbooks/patch-key-rotation.md. rotatePatchKeyReason is required;
	// rotatePatchKeyRevokeOld additionally tells devices to drop the old key.
	rotatePatchKey          bool
	rotatePatchKeyReason    string
	rotatePatchKeyRevokeOld bool
	devPrincipal            string
	consoleDir              string
	// consolePath mounts the console under a path (e.g. /app) and siteDir
	// serves a static website at the root of the same origin.
	consolePath string
	siteDir     string
	// metricsAddr is the Prometheus listen address. Empty disables it; when
	// -metrics-token is also set the endpoint requires bearer authentication.
	metricsAddr  string
	metricsToken string
	baseURL      string
	// google is the shared "Sign in with Google" client (google.go).
	google googleFlags
	// healthCheck probes a URL and exits. The image has no shell and no curl, so
	// a container healthcheck has nothing else to call.
	healthCheck string
	// licensePath is the signed entitlement file. Required by the private
	// edition, ignored by the multi-tenant service where we are the operator.
	licensePath string
	// contentPath is the signed detector content pack. Optional everywhere: the
	// built-in detector set is complete, and a pack adds to it.
	contentPath string
	// acceptKEKChange lets a deployment start when DLP_CA_KEK no longer opens
	// what sealed the database. Everything sealed under the old key stays
	// unreadable; this only stops the check from blocking a deployment whose key
	// is genuinely lost. Named to be hard to type by accident.
	acceptKEKChange bool
	// smtpHost, smtpPort and smtpFrom configure the email one-time-code
	// platformAdminToken guards the platform operations on an account
	// (suspend, unsuspend, record a failed or recovered charge). Empty
	// disables them; see internal/server/api/account.go.
	platformAdminToken string
	// platformOperators are the email addresses that may sign in to the platform
	// operator console by emailed code (-platform-operators). Empty disables it.
	platformOperators string
	// sign-in path. Empty smtpHost disables it -- the console then reports
	// email_otp: false and the two endpoints answer 503. Credentials are not
	// flags: see DLP_SMTP_USERNAME and DLP_SMTP_PASSWORD.
	smtpHost, smtpPort, smtpFrom string
	// statusAdminToken guards posting incidents to the public status page.
	// Platform-level, not a tenant role: an incident is a message to every
	// tenant at once. Empty disables the write endpoints.
	statusAdminToken string
	// region is the static label the status page prints for where this
	// deployment runs, e.g. "India · ap-south-1". Informational only.
	region string
	// environment is what this deployment is -- production, staging,
	// development, local or test -- as the operator states it. The console
	// shows it as a chip in the top bar so nobody mistakes staging for
	// production. Empty (the default) shows no chip: the server never works
	// it out from its host name or base URL.
	environment string
	// selfServeSignup exposes POST /api/v1/signup and its two siblings, so a
	// person with a work email can create a workspace without an operator.
	// Only the multi-tenant service: -tenancy single ignores it.
	selfServeSignup bool
	// agentPush allows installing the agent over SSH from the console.
	agentPush bool
	// trustedProxies names the load balancers in front of this process, as
	// comma-separated CIDRs. Only a request from one of them has its client
	// address read from X-Forwarded-For; empty ignores the header entirely.
	// Keys the per-source throttles and the session list, never authorisation.
	trustedProxies string
	// patchRepoDir is the on-premises/local-filesystem fallback directory the
	// patch control plane stores approved package binaries under
	// (content-addressed by SHA-256), used only when no object store is
	// configured. With neither this nor an object store the patch role is
	// disabled: the module is still compiled in, but no patch.Service is
	// constructed and the api role behaves as it does today. The deployment-wide bundle-signing key also needs a sealer, so
	// the role additionally requires DLP_CA_KEK.
	patchRepoDir string
	// patchEnabled switches the patch control plane on. It is on by default
	// and still needs a sealer (DLP_CA_KEK); -patch=false (DLP_PATCH_ENABLED=false)
	// ships a DLP-only server.
	patchEnabled bool
	// patchDownloadMode (auto|presigned|stream) and patchPresignTTL (a Go
	// duration, 30s..15m) say how an approved package reaches a device; see
	// patchDelivery. Empty selects the defaults, auto and 5m.
	patchDownloadMode string
	patchPresignTTL   string
	// patchMaxBundleBytes caps one uploaded bundle (POST /api/v1/patch/bundles;
	// a positive integer, default 2 GiB), patchQuarantineDir is the local
	// intake scratch directory (never served; default
	// <os.TempDir>/dssone-patch-quarantine), patchVendorRootsFile adds pinned
	// code-signing roots (PEM) to the system roots for the intake
	// vendor-signature check, and patchRequireVendorSignature rejects bundles
	// with an invalid or unsigned payload. See patchIntake.
	patchMaxBundleBytes         string
	patchQuarantineDir          string
	patchVendorRootsFile        string
	patchRequireVendorSignature bool
	patchScanCommand            string
	patchInboxDir               string
	auditExportDir              string
	// ingestMaxEventsPerMinute is the per-tenant hard ingest cap, the number
	// of events one tenant may push across all ingest replicas (shared DB counter) in the rate-limit
	// window before batches are refused with a 429 and asked to retry. The
	// soft backpressure threshold is derived from it (see ingest package).
	// Zero means the ingest package default, so an unset flag leaves every
	// deployment's behaviour exactly as it is today. Read only on roles that
	// run ingest.
	ingestMaxEventsPerMinute int
	// agentEnrollRateLimit and agentEnrollRateWindow set the per-source-address
	// throttle on POST /api/agent/v1/enroll (agentapi.SetEnrollRateLimit).
	// Zero keeps the built-in 30 per 5 minutes. Raise the limit for a rollout
	// where many machines enrol through one NAT address.
	agentEnrollRateLimit  int
	agentEnrollRateWindow time.Duration
	// objectStore* select and configure the object-storage backend that holds
	// evidence, reports, exports and the log lake (internal/objstore). All empty
	// means nothing is configured and nothing is opened: no directory is created
	// and startup is exactly as before. The S3 access key and secret are
	// deliberately not flags: see DLP_OBJECTSTORE_S3_ACCESS_KEY_ID and
	// DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY (each with a _FILE variant).
	objectStoreBackend     string
	objectStoreDir         string
	objectStoreS3Endpoint  string
	objectStoreS3Region    string
	objectStoreS3Bucket    string
	objectStoreS3Prefix    string
	objectStoreS3PathStyle bool

	// lake* configure the optional log lake (internal/server/lake): off by
	// default, and when off nothing below runs, no route answers and ingest
	// is byte-for-byte as before. It needs an object store (above).
	lakeEnabled bool
	lakeMode    string
	lakeNodeID  string
	// activityArchive turns on the full activity log's archive
	// (internal/server/activity): agents' activity uploads are written to the
	// object store before they are acknowledged. On by default when an object store is configured; while off the
	// upload route answers 503 and agents keep their activity locally.
	activityArchive bool

	// The payment provider behind the billing seam (
	// internal/server/billing/providers): "manual", the default that records
	// what is owed and collects nothing, or "dryrun", the simulated gateway
	// that runs the same path a real one will without a bank.
	// paymentWebhookSecret is the dry-run's HMAC key, via
	// DLP_PAYMENT_WEBHOOK_SECRET(_FILE) like the other secrets; empty means
	// the dry-run accepts no callback, which is the safe state.
	paymentProvider      string
	paymentWebhookSecret string
	// hstsMaxAge is the Strict-Transport-Security max-age, in seconds.
	// Zero disables the header (or set DLP_HSTS_MAX_AGE).
	hstsMaxAge int
	// backup* configure the backup subcommand (G-114).
	backupDir         string
	backupTenantID    string
	backupExport      bool
	backupRun         bool
	backupList        bool
	backupVerifyPath  string
	backupRestorePath string
	backupPassphrase  string
	// setupAdmin runs the first-owner bootstrap setup code flow (G-104).
	setupAdmin bool
	// resetAdmin resets the admin user's password (G-104).
	resetAdmin bool
	// setupAdminEmail is the admin email for the reset-admin flow.
	setupAdminEmail string
}

// envInt reads an integer flag default from the environment, falling back to
// fallback when the variable is unset. A set but malformed value returns -1 so
// run() can refuse to start rather than silently ignore an operator's cap.
// Separate from the string env defaults the other flags use inline because a
// flag.IntVar default must already be an int: the parse cannot live in the
// flag call.
func envInt(name string, fallback int) int {
	s := os.Getenv(name)
	if s == "" {
		return fallback
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return v
}

// envDuration reads a duration flag default from the environment. Unset is
// zero; a malformed value returns -1 so run() refuses to start, as envInt does.
func envDuration(name string) time.Duration {
	s := os.Getenv(name)
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return -1
	}
	return d
}

// readConfigFile reads a simple KEY=VALUE configuration file and sets each
// matching environment variable, but only when the variable is not already set
// in the environment. This means command-line flags (read via os.Getenv after
// flag.Parse sets the env) always take precedence.
//
// Blank lines and lines starting with # are ignored. Everything after the
// first = on a non-comment line is the value, verbatim (no quoting).
func readConfigFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return // file absent is fine — no config to read
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		// Set only when not already present so flags win.
		if _, exists := os.LookupEnv(key); !exists {
			os.Setenv(key, val)
		}
	}
}

func main() {
	var cfg config
	flag.StringVar(&cfg.role, "role", "combined", "api | ingest | combined")
	flag.StringVar(&cfg.tenancy, "tenancy", "multi", "multi | single (single = private edition)")
	flag.StringVar(&cfg.addr, "addr", ":8443", "console API listen address")
	flag.StringVar(&cfg.agentAddr, "agent-addr", os.Getenv("DLP_AGENT_ADDR"),
		"agent mTLS listen address (empty disables the agent listener; or set DLP_AGENT_ADDR)")
	flag.StringVar(&cfg.agentURL, "agent-url", os.Getenv("DLP_AGENT_URL"),
		"public URL of the agent listener, shown in the console's install command (or set DLP_AGENT_URL)")
	flag.StringVar(&cfg.agentDistDir, "agent-dist-dir", os.Getenv("DLP_AGENT_DIST_DIR"),
		"directory of agent binaries and their SHA256SUMS; serves the one-line agent installer from the console origin (or set DLP_AGENT_DIST_DIR)")
	flag.StringVar(&cfg.minAgentVersion, "min-agent-version", os.Getenv("DLP_MIN_AGENT_VERSION"),
		"platform-wide minimum supported agent version, e.g. 1.4.0; older agents are told to update and shown as unsupported (or set DLP_MIN_AGENT_VERSION)")
	flag.StringVar(&cfg.agentCert, "agent-cert", os.Getenv("DLP_AGENT_CERT"),
		"PEM certificate file for the agent listener (or set DLP_AGENT_CERT, or DLP_AGENT_CERT_PEM for the text)")
	flag.StringVar(&cfg.agentKey, "agent-key", os.Getenv("DLP_AGENT_KEY"),
		"PEM private key file for the agent listener (or set DLP_AGENT_KEY, or DLP_AGENT_KEY_PEM for the text)")
	cfg.agentCertPEM = os.Getenv("DLP_AGENT_CERT_PEM")
	cfg.agentKeyPEM = os.Getenv("DLP_AGENT_KEY_PEM")
	flag.BoolVar(&cfg.migrate, "migrate", false, "apply migrations and exit")
	flag.BoolVar(&cfg.verify, "verify", false,
		"check that this database is usable by this process and exit; run it after a restore. "+
			"Also checks the object store and patch repository when configured")
	flag.BoolVar(&cfg.rekey, "rekey", false,
		"re-seal every secret from the current key to the next one and exit; "+
			"set DLP_CA_KEK_NEXT or DLP_KMS_NEXT_*, and stop the control plane first")
	flag.BoolVar(&cfg.rotatePatchKey, "rotate-patch-key", false,
		"mint a new patch signing key, publish a rotation document signed by the old one to devices, and exit; "+
			"needs -rotate-patch-key-reason and DLP_CA_KEK; restart API replicas afterwards")
	flag.StringVar(&cfg.rotatePatchKeyReason, "rotate-patch-key-reason", "",
		"why the patch signing key is being rotated (required with -rotate-patch-key; recorded in the signed document)")
	flag.BoolVar(&cfg.rotatePatchKeyRevokeOld, "rotate-patch-key-revoke-old", false,
		"with -rotate-patch-key, also tell devices to stop trusting the old key; only for decommissioning "+
			"a key whose private half is not believed compromised")
	flag.StringVar(&cfg.consoleDir, "console-dir", "", "serve the built console from this directory")
	flag.StringVar(&cfg.consolePath, "console-path", "",
		"serve the console under this path, e.g. /app (the console must be built with CONSOLE_BASE=/app/); empty serves it at the root")
	flag.StringVar(&cfg.siteDir, "site-dir", "",
		"serve a static website from this directory at the root (needs -console-path)")
	flag.StringVar(&cfg.metricsAddr, "metrics-addr", "",
		"Prometheus listen address, e.g. 127.0.0.1:9090 (empty disables it)")
	flag.StringVar(&cfg.metricsToken, "metrics-token", "",
		"bearer token required to scrape /metrics (empty leaves it unauthenticated; "+
			"use this when the metrics port is not on an internal interface)")
	flag.StringVar(&cfg.healthCheck, "health-check", "",
		"GET this URL, print the status, and exit non-zero unless it answers 200; "+
			"for a container healthcheck in an image with no shell")
	flag.StringVar(&cfg.licensePath, "license", "",
		"path to the signed licence file; required with -tenancy single "+
			"(or set DLP_LICENSE_FILE)")
	flag.StringVar(&cfg.platformAdminToken, "platform-admin-token", os.Getenv("DLP_PLATFORM_ADMIN_TOKEN"),
		"shared secret for the platform account operations (POST /api/v1/account/suspend and friends) "+
			"(or set DLP_PLATFORM_ADMIN_TOKEN; empty disables them)")
	flag.StringVar(&cfg.platformOperators, "platform-operators", os.Getenv("DLP_PLATFORM_OPERATORS"),
		"comma-separated email addresses of the platform operators, who sign in by emailed code to the "+
			"platform console and run every workspace's plan, prices and access; needs the SMTP relay "+
			"(or set DLP_PLATFORM_OPERATORS; empty disables operator sign-in)")
	flag.StringVar(&cfg.contentPath, "content", "",
		"path to a signed detector content pack; adds to the built-in detectors "+
			"(or set DLP_CONTENT_FILE)")
	registerGoogleFlags(flag.CommandLine, &cfg.google)
	flag.StringVar(&cfg.baseURL, "base-url", "",
		"this deployment's public origin, e.g. https://dlp.example.com — required for single sign-on")
	flag.StringVar(&cfg.smtpHost, "smtp-host", "",
		"SMTP relay for the email sign-in code, e.g. smtp.example.com (empty disables email sign-in; "+
			"credentials are DLP_SMTP_USERNAME / DLP_SMTP_PASSWORD)")
	flag.StringVar(&cfg.smtpPort, "smtp-port", "587", "SMTP relay port; 587 (STARTTLS) unless the relay says otherwise")
	flag.StringVar(&cfg.smtpFrom, "smtp-from", "", "envelope and header From address for the sign-in code email")
	flag.StringVar(&cfg.statusAdminToken, "status-admin-token", os.Getenv("DLP_STATUS_ADMIN_TOKEN"),
		"bearer token that may post incidents to the public status page "+
			"(or set DLP_STATUS_ADMIN_TOKEN; empty disables posting)")
	flag.StringVar(&cfg.region, "region", "",
		"label for where this deployment runs, shown on the status page, e.g. \"India · ap-south-1\"")
	flag.StringVar(&cfg.environment, "environment", "",
		"what this deployment is, shown as a chip in the console's top bar: "+
			"production | staging | development | local | test (empty shows no chip)")
	flag.BoolVar(&cfg.acceptKEKChange, "accept-kek-change", false,
		"start even though the configured key does not match what sealed this database; "+
			"everything sealed under the previous key becomes permanently unreadable. "+
			"Refused when the key manager simply did not answer: that is an outage, not a lost key")
	flag.BoolVar(&cfg.agentPush, "agent-push", false,
		"let administrators install the agent on Linux machines over SSH from the console (self-hosted control planes that can reach them)")
	flag.BoolVar(&cfg.selfServeSignup, "signup", false,
		"offer self-serve workspace sign-up on the console (multi-tenant service only; needs -smtp-host)")
	flag.StringVar(&cfg.devPrincipal, "dev-principal", "",
		"DEVELOPMENT ONLY: authenticate every console request as tenant-slug:email, using DLP_DEV_TOKEN")
	flag.StringVar(&cfg.trustedProxies, "trusted-proxies", "",
		"comma-separated CIDRs of the load balancers in front of this process; X-Forwarded-For is believed only from them (empty: never)")
	flag.BoolVar(&cfg.patchEnabled, "patch", os.Getenv("DLP_PATCH_ENABLED") != "false",
		"run the patch control plane (on by default; it still needs DLP_CA_KEK). "+
			"Set -patch=false or DLP_PATCH_ENABLED=false for a DLP-only server")
	flag.StringVar(&cfg.patchRepoDir, "patch-repo-dir", os.Getenv("DLP_PATCH_REPO_DIR"),
		"on-premises/local-filesystem fallback directory for approved package binaries, used only when no object store "+
			"is configured (or set DLP_PATCH_REPO_DIR; with neither, endpoints download from the vendor and the "+
			"server keeps no payloads; the control plane still runs when DLP_CA_KEK is set)")
	flag.StringVar(&cfg.patchDownloadMode, "patch-download-mode", os.Getenv("DLP_PATCH_DOWNLOAD_MODE"),
		"how devices fetch approved patches: auto (presigned URL when the object store can, else streamed over the "+
			"agent mTLS port), presigned (never streams; fails on an fs store) or stream "+
			"(or set DLP_PATCH_DOWNLOAD_MODE; default auto)")
	flag.StringVar(&cfg.patchPresignTTL, "patch-presign-ttl", os.Getenv("DLP_PATCH_PRESIGN_TTL"),
		"lifetime of a presigned patch download URL, a Go duration from 30s to 15m "+
			"(or set DLP_PATCH_PRESIGN_TTL; default 5m)")
	flag.StringVar(&cfg.patchMaxBundleBytes, "patch-max-bundle-bytes", os.Getenv("DLP_PATCH_MAX_BUNDLE_BYTES"),
		"largest patch bundle POST /api/v1/patch/bundles accepts, in bytes "+
			"(or set DLP_PATCH_MAX_BUNDLE_BYTES; default 2147483648 = 2 GiB)")
	flag.StringVar(&cfg.patchQuarantineDir, "patch-quarantine-dir", os.Getenv("DLP_PATCH_QUARANTINE_DIR"),
		"local scratch directory uploaded patch bundles are extracted into for checking; never served "+
			"(or set DLP_PATCH_QUARANTINE_DIR; default <temp dir>/dssone-patch-quarantine; must be writable)")
	flag.StringVar(&cfg.patchVendorRootsFile, "patch-vendor-roots-file", os.Getenv("DLP_PATCH_VENDOR_ROOTS_FILE"),
		"PEM file of extra code-signing roots trusted when patch intake verifies vendor (Authenticode) signatures, "+
			"added to the system roots (or set DLP_PATCH_VENDOR_ROOTS_FILE; empty: system roots only)")
	flag.BoolVar(&cfg.patchRequireVendorSignature, "patch-require-vendor-signature", os.Getenv("DLP_PATCH_REQUIRE_VENDOR_SIGNATURE") == "true",
		"reject an uploaded patch bundle whose payload has an invalid or missing vendor signature; formats with no "+
			"in-tree verifier (msu, msi, msix structural) still pass as unverified "+
			"(or set DLP_PATCH_REQUIRE_VENDOR_SIGNATURE=true; default off)")
	flag.StringVar(&cfg.patchScanCommand, "patch-scan-command", os.Getenv("DLP_PATCH_SCAN_COMMAND"),
		"optional external virus/malware scanner command executed on extracted bundle payloads (path appended as argument; 30s timeout)")
	flag.StringVar(&cfg.patchInboxDir, "patch-inbox-dir", os.Getenv("DLP_PATCH_INBOX_DIR"),
		"optional drop directory watched for signed .pmb bundles, .status.json acquisition reports, and .intel.json snapshots")
	flag.StringVar(&cfg.auditExportDir, "audit-export-dir", os.Getenv("DLP_AUDIT_EXPORT_DIR"),
		"optional WORM export directory where incremental signed audit batches and checkpoints.jsonl are written")
	flag.StringVar(&cfg.backupDir, "backup-dir", os.Getenv("DLP_BACKUP_DIR"),
		"directory for encrypted backup files; needs DLP_BACKUP_TENANT_ID with -backup/-backup-list "+
			"(or set DLP_BACKUP_DIR; default /var/backups/dssone)")
	flag.BoolVar(&cfg.backupRun, "backup", false,
		"run an encrypted dump of the whole database named by DLP_DATABASE_URL (tenant id authorises who may list it; not a per-tenant extract); needs DLP_BACKUP_DIR and DLP_BACKUP_TENANT_ID")
	flag.BoolVar(&cfg.backupExport, "backup-tenant-export", false,
		"write an encrypted, signed per-tenant export (one CSV per table, only the rows of -backup-tenant-id, read under that tenant's row-level security) to DLP_BACKUP_DIR and exit; verify it with -backup-verify")
	flag.BoolVar(&cfg.backupList, "backup-list", false,
		"list existing backups for the tenant named by -backup-tenant-id and exit")
	flag.StringVar(&cfg.backupVerifyPath, "backup-verify", "",
		"verify the integrity of the encrypted backup at this path and exit")
	flag.StringVar(&cfg.backupRestorePath, "backup-restore", "",
		"verify and restore the encrypted backup at this path into the database named by DLP_DATABASE_URL; works on an empty database using the signature file beside the backup; leave DLP_BACKUP_PASSPHRASE unset")
	flag.StringVar(&cfg.backupTenantID, "backup-tenant-id", os.Getenv("DLP_BACKUP_TENANT_ID"),
		"tenant to back up or list backups for (or set DLP_BACKUP_TENANT_ID)")
	flag.StringVar(&cfg.backupPassphrase, "backup-passphrase", os.Getenv("DLP_BACKUP_PASSPHRASE"),
		"not supported yet: backups are encrypted with the deployment KEK, and a non-empty value makes restore refuse (or set DLP_BACKUP_PASSPHRASE)")
	flag.BoolVar(&cfg.setupAdmin, "setup-admin", false,
		"generate a one-time setup code for the first local admin and exit; requires -tenancy single (private on-prem only)")
	flag.BoolVar(&cfg.resetAdmin, "reset-admin", false,
		"reset the admin user's password to a one-time code and exit; requires -tenancy single (private on-prem only)")
	flag.StringVar(&cfg.setupAdminEmail, "setup-admin-email", os.Getenv("DLP_SETUP_ADMIN_EMAIL"),
		"admin email for the reset-admin flow (or set DLP_SETUP_ADMIN_EMAIL)")
	flag.IntVar(&cfg.ingestMaxEventsPerMinute, "ingest-max-events-per-minute",
		envInt("DLP_INGEST_MAX_EVENTS_PER_MINUTE", 0),
		"per-tenant hard ingest cap: events one tenant may push per minute across ALL ingest replicas "+
			"(the counter is a shared database row) before batches are refused with 429 "+
			"(or set DLP_INGEST_MAX_EVENTS_PER_MINUTE; 0 keeps the built-in hard cap, a negative or "+
			"malformed value refuses to start; a soft backpressure threshold at 80% of the cap adds a "+
			"Retry-After header and a metric, advisory only)")
	flag.IntVar(&cfg.agentEnrollRateLimit, "agent-enroll-rate-limit",
		envInt("DLP_AGENT_ENROLL_RATE_LIMIT", 0),
		"enrolments allowed from one source address per -agent-enroll-rate-window on the agent listener "+
			"(or set DLP_AGENT_ENROLL_RATE_LIMIT; 0 keeps the built-in 30). Raise it when many machines "+
			"enrol through one NAT address; agents wait out a 429 and retry for up to 30 minutes")
	flag.DurationVar(&cfg.agentEnrollRateWindow, "agent-enroll-rate-window", envDuration("DLP_AGENT_ENROLL_RATE_WINDOW"),
		"the window -agent-enroll-rate-limit counts over (or set DLP_AGENT_ENROLL_RATE_WINDOW; 0 keeps the built-in 5m)")
	flag.StringVar(&cfg.objectStoreBackend, "objectstore-backend", os.Getenv("DLP_OBJECTSTORE_BACKEND"),
		"object storage backend for evidence, reports and the log lake: fs | s3 "+
			"(or set DLP_OBJECTSTORE_BACKEND; empty opens nothing)")
	flag.StringVar(&cfg.objectStoreDir, "objectstore-dir", os.Getenv("DLP_OBJECTSTORE_DIR"),
		"root directory of the fs object store (or set DLP_OBJECTSTORE_DIR; default /var/lib/dssone/objects)")
	flag.StringVar(&cfg.objectStoreS3Endpoint, "objectstore-s3-endpoint", os.Getenv("DLP_OBJECTSTORE_S3_ENDPOINT"),
		"S3-compatible endpoint, e.g. https://minio.internal:9000; empty uses AWS (or set DLP_OBJECTSTORE_S3_ENDPOINT)")
	flag.StringVar(&cfg.objectStoreS3Region, "objectstore-s3-region", os.Getenv("DLP_OBJECTSTORE_S3_REGION"),
		"S3 region used for request signing (or set DLP_OBJECTSTORE_S3_REGION)")
	flag.StringVar(&cfg.objectStoreS3Bucket, "objectstore-s3-bucket", os.Getenv("DLP_OBJECTSTORE_S3_BUCKET"),
		"S3 bucket (or set DLP_OBJECTSTORE_S3_BUCKET)")
	flag.StringVar(&cfg.objectStoreS3Prefix, "objectstore-s3-prefix", os.Getenv("DLP_OBJECTSTORE_S3_PREFIX"),
		"key prefix inside the bucket (or set DLP_OBJECTSTORE_S3_PREFIX)")
	flag.BoolVar(&cfg.objectStoreS3PathStyle, "objectstore-s3-path-style", os.Getenv("DLP_OBJECTSTORE_S3_PATH_STYLE") == "true",
		"use path-style S3 addressing (or set DLP_OBJECTSTORE_S3_PATH_STYLE=true; always on when an endpoint is set)")
	flag.BoolVar(&cfg.lakeEnabled, "lake-enabled", os.Getenv("DLP_LAKE_ENABLED") == "true",
		"write events to the optional log lake in the object store, with a tenant-scoped query/export API "+
			"(or set DLP_LAKE_ENABLED=true; needs an object store; default off)")
	flag.StringVar(&cfg.lakeMode, "lake-mode", cmp.Or(os.Getenv("DLP_LAKE_MODE"), "mirror"),
		"log lake mode: mirror (every event also goes to the lake, best effort; Postgres unchanged) | "+
			"tiered (allow/log events go only to the lake and the batch is not acknowledged until written) "+
			"(or set DLP_LAKE_MODE; unknown values refuse to start)")
	flag.StringVar(&cfg.lakeNodeID, "lake-node-id", os.Getenv("DLP_LAKE_NODE_ID"),
		"node name in log-lake object keys, distinguishing replicas (or set DLP_LAKE_NODE_ID; default the hostname)")
	flag.BoolVar(&cfg.activityArchive, "activity-archive", os.Getenv("DLP_ACTIVITY_ARCHIVE") == "true",
		"archive every device's activity log in the object store and sweep it by the workspace's activity retention "+
			"(or set DLP_ACTIVITY_ARCHIVE=true or false; needs an object store; default on whenever one is configured)")
	flag.StringVar(&cfg.paymentProvider, "payment-provider", os.Getenv("DLP_PAYMENT_PROVIDER"),
		"the provider behind the billing ledger: manual (default, records what is owed and collects nothing) | "+
			"dryrun (a simulated gateway: the same charge, refund and webhook path a real one takes, without a bank "+
			"(or set DLP_PAYMENT_PROVIDER))")
	flag.StringVar(&cfg.paymentWebhookSecret, "payment-webhook-secret", "",
		"HMAC key the dry-run provider signs and verifies webhook callbacks with; "+
			"read from DLP_PAYMENT_WEBHOOK_SECRET or its _FILE variant, like the other secrets "+
			"(empty refuses every callback)")
	flag.IntVar(&cfg.hstsMaxAge, "hsts-max-age", envInt("DLP_HSTS_MAX_AGE", 0),
		"Strict-Transport-Security max-age in seconds; 0 disables the header "+
			"(or set DLP_HSTS_MAX_AGE; read from /etc/dssone/dssone.conf if present)")

	// Read /etc/dssone/dssone.conf before flag.Parse. Each KEY=VALUE line sets
	// the matching environment variable only if it is not already set, so
	// command-line flags always take precedence.
	readConfigFile("/etc/dssone/dssone.conf")

	flag.Parse()

	// Every line is also kept in a ring of the last 2,000 for the owner's
	// consented support bundle (internal/server/logring).
	log := slog.New(logring.NewHandler(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}), serverLogRing))

	if err := run(cfg, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stopTelemetry, err := telemetry.Start(ctx, log)
	if err != nil {
		return err
	}
	defer stopTelemetry(context.WithoutCancel(ctx))

	if cfg.healthCheck != "" {
		return runHealthCheck(ctx, cfg.healthCheck)
	}
	if cfg.migrate {
		return runMigrations(ctx, log)
	}
	if cfg.verify {
		return runPreflight(ctx, cfg)
	}
	if cfg.rekey {
		return runRekey(ctx, log)
	}
	if cfg.rotatePatchKey {
		return runRotatePatchKey(ctx, cfg)
	}
	if cfg.backupRun || cfg.backupList || cfg.backupExport || cfg.backupVerifyPath != "" || cfg.backupRestorePath != "" {
		return runBackup(ctx, cfg, log)
	}
	if cfg.setupAdmin {
		return runSetupAdmin(ctx, cfg, log)
	}
	if cfg.resetAdmin {
		return runResetAdmin(ctx, cfg, log)
	}
	if err := validateConsolePath(cfg); err != nil {
		return err
	}
	if err := api.ValidEnvironment(cfg.environment); err != nil {
		return err
	}
	// consoleURL is where the console lives: links in mail, notifications,
	// invitations and webhooks point here. The OIDC redirect URI and the SIEM
	// host keep using the bare origin, because the API stays at the root.
	consoleURL := cfg.baseURL
	if cfg.baseURL != "" && cfg.consolePath != "" {
		consoleURL = strings.TrimRight(cfg.baseURL, "/") + cfg.consolePath
	}
	if cfg.rotatePatchKeyReason != "" || cfg.rotatePatchKeyRevokeOld {
		return errors.New("-rotate-patch-key-reason and -rotate-patch-key-revoke-old only apply with -rotate-patch-key")
	}
	r, err := parseRole(cfg.role)
	if err != nil {
		return err
	}
	if cfg.agentEnrollRateLimit < 0 || cfg.agentEnrollRateWindow < 0 {
		return errors.New("-agent-enroll-rate-limit / -agent-enroll-rate-window must be non-negative " +
			"(DLP_AGENT_ENROLL_RATE_LIMIT a whole number, DLP_AGENT_ENROLL_RATE_WINDOW a duration such as 5m)")
	}
	if cfg.ingestMaxEventsPerMinute < 0 {
		return errors.New("-ingest-max-events-per-minute / DLP_INGEST_MAX_EVENTS_PER_MINUTE must be a non-negative integer")
	}
	// The object store is opened only when an operator configured one, so a
	// deployment that sets nothing starts exactly as before. No consumer takes
	// it but the log lake, which is why a bad configuration is refused here
	// rather than at first use.
	objStore, err := buildObjectStore(cfg, log)
	if err != nil {
		return err
	}
	if err := validateLakeConfig(cfg, objStore, log); err != nil {
		return err
	}
	resolveActivityArchive(&cfg, objStore, log)
	if err := validateActivityConfig(cfg, objStore); err != nil {
		return err
	}
	if err := checkAgentURL(cfg.agentURL); err != nil {
		return err
	}
	warnAgentSettings(cfg, log)
	if cfg.agentAddr != "" && !r.RunsIngest() {
		log.Warn("-agent-addr is set but this role does not run ingest; no agent listener will be served", "role", cfg.role)
	}

	reg := metrics.New()
	// Outbound circuit breakers publish their open count per integration kind.
	breaker.Default.SetMetrics(reg)
	reg.Gauge(metrics.BuildInfo, "Always 1; the labels carry the build.",
		map[string]string{"version": version, "commit": commit}, 1)

	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL): %w", err)
	}

	// The payment provider behind the billing ledger (internal/server/billing/
	// providers). Manual is the default and collects nothing: an invoice is
	// recorded as owed and finance settles it. Dry-run simulates the same
	// charge, refund and webhook path a contracted gateway would take, without
	// a bank. A kind the selector does not know is a configuration error, not
	// a silent fallback: starting with a provider the operator did not ask for
	// is a ledger that bills in a shape nobody reads.
	// The dry-run's webhook key comes through the same _FILE mechanism every
	// other secret does; an empty key is a valid configuration, it just means
	// the provider refuses every callback. The flag wins over the variable,
	// like every other secret with a flag: the value the operator typed on
	// the command line is the one in force. secretFrom's error (both inline
	// and _FILE set) is fatal, not a dropped key: the question "which value
	// is in force" must have one answer, the reason the KMS slots give.
	webhookKey := cfg.paymentWebhookSecret
	if webhookKey == "" {
		webhookKey, err = secretFrom("DLP_PAYMENT_WEBHOOK_SECRET")
		if err != nil {
			return fmt.Errorf("payment webhook secret: %w", err)
		}
	}
	paymentProvider, err := providers.Select(cfg.paymentProvider, providers.Options{
		WebhookSecret: webhookKey,
	})
	if err != nil {
		log.Error("unknown payment provider", "kind", cfg.paymentProvider, "err", err)
		return err
	}
	// Cancel before closing the pool, never after.
	//
	// The deferred stop() above is registered first and so runs last, which left
	// every background worker running against a pool that had just gone away.
	// They report that as an error, so a clean shutdown -- or any failure further
	// down this function -- printed "closed pool" from three goroutines as though
	// something had broken. Cancelling first means they see a cancelled context,
	// which they already know to keep quiet about.
	defer func() {
		stop()
		db.Close()
	}()
	go supervise.Loop(ctx, log, reg, "poll_pool_stats", func(ctx context.Context) { pollPoolStats(ctx, db, reg) })

	// events is range-partitioned by month (0076) and an insert into a month with
	// no partition fails, so make sure the next few exist before any listener can
	// take an event. A failure only warns: the worker below retries hourly, and
	// refusing to start would turn a transient database error into an outage.
	// The worker runs on EVERY role, ingest-only replicas included; it is
	// advisory-locked in the database, so replicas cannot both create.
	if _, err := db.EnsureEventPartitions(ctx, maintenance.EventPartitionMonthsAhead); err != nil {
		log.Warn("could not ensure events partitions at startup", "err", err)
	}
	// And the months behind: a laptop reconnecting after a long outage sends
	// events dated that far back, and ingest accepts them (ingest.MaxEventAge).
	if _, err := db.EnsurePastEventPartitions(ctx, maintenance.EventPartitionMonthsBehind); err != nil {
		log.Warn("could not ensure past events partitions at startup", "err", err)
	}
	go supervise.Loop(ctx, log, reg, "event_partition_maintenance", func(ctx context.Context) { maintenance.RunEventPartitionMaintenance(ctx, db, log, reg) })

	// One sealer for the whole process, built here and passed down.
	//
	// It used to be constructed at each of five call sites, which was harmless
	// while it was a key in memory and is not once it can be a client with a
	// connection pool pointed at the customer's key manager: five of those means
	// five pools, five health checks, and five different objects to reason about
	// when one of them starts failing.
	sealer, err := buildSealer(reg)
	if err != nil {
		return err
	}

	// Can the key be reached at all, before asking whether it is the right one.
	// A key manager that does not answer must never be diagnosed as a key that
	// does not match; see internal/server/deploykey.
	if err := checkKeyManager(ctx, sealer, log); err != nil {
		return err
	}

	// Before anything reads or writes a sealed value, and before any background
	// worker starts. Coming up with the wrong key and then discovering it at the
	// first bundle publish is the failure this replaces; every minute spent
	// running on the wrong key seals more data nothing can read later.
	if err := checkDeploymentKey(ctx, db, sealer, cfg, log); err != nil {
		return err
	}

	// The installation's own identity, and the licence that names it. Before the
	// enrollment service, because the seat check hangs off it.
	deployment, err := db.EstablishDeployment(ctx, time.Now())
	if err != nil {
		return err
	}
	log.Info("deployment", "id", deployment.ID, "installed_at", deployment.InstalledAt)

	licenseSvc, err := loadLicense(ctx, db, cfg, deployment, log)
	if err != nil {
		return err
	}

	// Which edition this process is -- the hosted multi-tenant plane or the
	// private single-tenant one -- is not a build flag but a reading of how it
	// was started. Resolve is pure (no store, no licence, no network), so this
	// one self-check line and any later caller classify it the same way. A
	// licensed deployment is only governed by its licence when it is also
	// single-tenant; the patch plane needs both a repo directory and a sealer,
	// the same pair patchSvc is constructed from below.
	licenceConfigured := licenseSvc != nil
	patchEnabled := cfg.patchEnabled && sealer != nil
	ed := edition.Resolve(cfg.tenancy, licenceConfigured, patchEnabled)
	log.Info("edition", ed.LogArgs()...)

	enrollSvc, bundleSvc, err := buildEnrollment(db, sealer, log, reg)
	if err != nil {
		return err
	}
	if bundleSvc != nil {
		// The employee notice lives at the root of the console's origin.
		bundleSvc.SetNoticeBase(bundle.OriginOf(consoleURL))
	}
	// Needs no optional configuration the way enrollment and bundles do --
	// commands have no CA, no signing key, nothing that fails to configure --
	// so it is always available rather than conditionally nil.
	commandsSvc := commands.New(db, time.Now)
	contentPack, contentInfo, err := loadContent(cfg, reg, log)
	if err != nil {
		return err
	}
	if bundleSvc != nil && contentPack != "" {
		bundleSvc.WithContent(contentPack)
	}
	if enrollSvc != nil {
		// Typed nil is fine and deliberate: every method on *licensing.Service is
		// nil-safe, and an unlicensed deployment enrolls without limit.
		enrollSvc.SetSeatChecker(licenseSvc)
	}
	go supervise.Loop(ctx, log, reg, "license_svc_run", func(ctx context.Context) { licenseSvc.Run(ctx, log, reg) })

	verifier, err := buildVerifier(ctx, db, cfg.devPrincipal, log)
	if err != nil {
		return err
	}

	// The running server's relay: flags only. No environment fallback here --
	// this process's sign-in configuration must not come from a host whose
	// environment it does not own. buildMail is the shared decision, so the
	// -verify preflight and the start-up path cannot disagree about what is
	// configured.
	mailSvc, mailNote, mailHost := buildMail(cfg, false)
	switch mailNote {
	case mailNoteAvailable:
		log.Info("email sign-in available", "smtp_host", mailHost)
	case mailNoteNoHost:
		log.Info("-smtp-host is not set; email sign-in is unavailable")
	default:
		log.Warn("-smtp-host is set but -smtp-from is not; email sign-in is unavailable")
	}

	// Ingest-role workers: both long-polls feed the agent listener the ingest
	// role serves. The bundle poller fans policy out to the agents' policy
	// long-poll, and the command poller feeds the agents' command long-poll;
	// the bundle poller is not needed by the console, so an api-only replica
	// does not run it. The command poller runs on EVERY role: besides waking
	// agent long-polls it polls CommandsCompletedSince to wake the console's
	// Results().Wait when an agent reports on another replica, so an api-only
	// replica needs it or dispatch-and-wait stalls to its timeout. It takes a
	// row lock, so it is safe wherever it runs.
	//
	// Known bound in the split topology: a ring promotion runs on the api
	// replica and its NotifyTenant wake is in-process, so ingest replicas pick
	// up the new ring assignment when the agents' policy long-poll expires,
	// not instantly.
	if r.RunsIngest() && bundleSvc != nil {
		go supervise.Loop(ctx, log, reg, "bundle_svc_run", func(ctx context.Context) { bundleSvc.Run(ctx, log) })
	}
	go supervise.Loop(ctx, log, reg, "commands_svc_run", func(ctx context.Context) { commandsSvc.Run(ctx, log) })

	// Outbound webhooks. The service is constructed for every role because both
	// the console and the ingest pipeline emit webhooks; the delivery worker
	// runs on every replica (both roles legitimately produce deliveries) and is
	// safe there -- a due delivery is claimed with a locked UPDATE, so two
	// workers split the queue rather than each sending it. The address policy is
	// the SIEM forwarder's, for the same reason: a tenant's URL is input to our
	// own network.
	webhooksSvc := webhooks.New(db, sealer, siem.ReachFor(cfg.tenancy), consoleURL, time.Now)
	go supervise.Loop(ctx, log, reg, "webhooks_svc_run", func(ctx context.Context) { webhooksSvc.Run(ctx, log) })

	// Notifications: each person's feed, their email on their own schedule,
	// and the workspace routes. One service, shared by the console API,
	// ingest, the rollout promoter and the escalation sweep, so every event
	// goes through the same preferences and the same content rule. The
	// tick below drains queued digests and emits the weekly summary; safe
	// on every replica for the reasons its own comment gives.
	notifySvc := notify.New(db, notify.Options{
		Mailer: mailSvc, Sealer: sealer, Reach: siem.ReachFor(cfg.tenancy), BaseURL: consoleURL, Log: log,
	})

	// Native tickets, response playbooks and clean-up links: shared by the
	// console API (an analyst's "Create ticket", the playbook and clean-up
	// pages) and its own worker below, which drains the incident outbox
	// ingest and the escalation sweep fill and reads ServiceNow and Jira
	// records back. Safe on every replica: outbox rows are claimed with a
	// lease, and every action is keyed so a repeat does nothing.
	automationOpts := automation.Options{
		DB: db, Sealer: sealer, Reach: siem.ReachFor(cfg.tenancy), Notify: notifySvc,
		Webhooks: webhooksSvc, Mailer: mailSvc, BaseURL: consoleURL, Log: log,
	}
	if cfg.tenancy != "single" {
		automationOpts.TicketingAllows = func(ctx context.Context, tenantID uuid.UUID) bool {
			return billing.TenantAllows(ctx, db, tenantID, billing.FeatureTicketing)
		}
	}
	automationSvc := automation.New(automationOpts)

	// Automation workflows (PRD 18): scheduled and event-driven workflows of
	// catalogue actions with R0-R4 risk levels. Built here, before any worker
	// starts, so the incident worker and the coverage and KEV sweeps (through
	// notifySvc's event sink) can fire it; its executors are connected below
	// once the patch control plane exists. The console API connects the
	// approval workflow engine (PRD 17) as its gate; a process with no
	// console has none, so there R3 actions without a pre-authorisation and
	// every R4 action are refused (fail closed) -- the loop that executes
	// runs only on console replicas anyway.
	workflowsSvc := automation.NewWorkflows(automation.WorkflowOptions{DB: db, Log: log})
	automationSvc.SetWorkflows(workflowsSvc)
	notifySvc.SetEventSink(workflowsSvc.Fire)

	// Tamper protection: shared by the console (Security controls, uninstall
	// codes) and the agent listener (signed settings, tamper reports), so a
	// key opened by one is cached for both. Nothing to sign with and nothing
	// to seal under without a key encryption key.
	var tamperSvc *tamper.Service
	if sealer != nil && bundleSvc != nil {
		tamperSvc = tamper.New(db, sealer, bundleSvc, notifySvc, log)
		// gaps-p8 (GC5): the owner's rotation schedule, if one is set.
		go supervise.Loop(ctx, log, reg, "tamper_svc_auto_rotate", func(ctx context.Context) { tamperSvc.RunAutoRotate(ctx, log) })
	}

	// Approved exceptions and offline codes: shared by the console (approve,
	// revoke, issue a code) and the agent listener (each device's signed
	// exceptions document), so a key opened by one is cached for both.
	var exceptionsSvc *exceptions.Service
	if sealer != nil && bundleSvc != nil {
		exceptionsSvc = exceptions.New(db, sealer, bundleSvc, log)
	}

	// IT operations (capability switches, isolation, file retrieval, FIM):
	// shared by the console and the agent listener like the two above.
	var itopsSvc *itops.Service
	if sealer != nil && bundleSvc != nil {
		itopsSvc = itops.New(db, sealer, bundleSvc, notifySvc, log)
	}
	// Remote connect: shared by the console (requests, the technician's
	// signalling) and the agent listener (the device's), so both sides of a
	// session see one mailbox on this replica. TURN credentials are derived
	// from DLP_REMOTE_TURN_SECRET per request and never stored or logged;
	// see docs/deploy/remote-connect.md.
	remoteOpt := remote.Options{
		Notify: notifySvc, Log: log, Wake: commandsSvc.Pending().Notify,
		ICE: remote.ICEConfig{
			STUNURLs:   splitList(os.Getenv("DLP_REMOTE_STUN_URLS")),
			TURNURLs:   splitList(os.Getenv("DLP_REMOTE_TURN_URLS")),
			TURNSecret: []byte(os.Getenv("DLP_REMOTE_TURN_SECRET")),
		},
	}
	if sealer != nil && bundleSvc != nil {
		remoteOpt.Sealer, remoteOpt.Keys = sealer, bundleSvc
	}
	remoteSvc := remote.New(db, remoteOpt)
	// Settles sessions past a deadline (an unanswered prompt is a refusal).
	// Each settle re-reads under a row lock, so it is safe on every replica.
	go supervise.Loop(ctx, log, reg, "remote_svc_run", func(ctx context.Context) { remoteSvc.Run(ctx) })

	// Break-glass elevation: shared by the console API (which asks it whether a
	// caller holds a live grant on every request) and the expiry sweep below.
	breakGlassSvc := breakglass.New(db, breakglass.Options{
		Webhooks: webhooksSvc, Notify: notifySvc, Metrics: reg, Log: log,
	})

	// Console-driven sweeps. These serve the console surface -- the ticket
	// plan, the notification digest tick, the quarantine/escalation sweeps, the
	// fleet gauges, the account and billing clocks -- so they run on api and
	// combined but not on an ingest-only replica, which has no console to serve.
	// Each is safe wherever it runs; they are grouped here only to gate them on
	// the role, not to change what any one of them does.
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "notification_ticks", func(ctx context.Context) { maintenance.RunNotificationTicks(ctx, notifySvc, log, reg) })
		// Break-glass expiry: writes the audit row and the alert when a grant
		// ends. Expiry itself is enforced at read time in SQL, so this is not
		// what keeps a grant from outliving its window. Idempotent
		// (ended_audited under a row lock), so it is safe on every replica.
		go supervise.Loop(ctx, log, reg, "break_glass_svc_run", func(ctx context.Context) { breakGlassSvc.Run(ctx, reg) })

		// Migration 0127 turned vendor support access off in every workspace
		// and ended live support sessions; it cannot hash the audit row that
		// tells each affected workspace's owners, so it is written here, once.
		// Idempotent under a row lock, so safe on every replica.
		go func() {
			n, err := db.AuditSupportAccessUpgrade(ctx, time.Now())
			if err != nil {
				log.Warn("support access upgrade audit", "written", n, "err", err)
			} else if n > 0 {
				log.Info("support access upgrade audited", "workspaces", n)
			}
		}()
		// Migration 0131 took the claimed mailbox off the Outlook add-in's
		// stored events and flagged the incidents opened from them; the audit
		// row saying so per workspace is written here, once, the same way.
		go func() {
			n, err := db.AuditMailAddinBackfill(ctx, time.Now())
			if err != nil {
				log.Warn("mail add-in backfill audit", "written", n, "err", err)
			} else if n > 0 {
				log.Info("mail add-in backfill audited", "workspaces", n)
			}
		}()

		go supervise.Loop(ctx, log, reg, "quarantine_sweep", func(ctx context.Context) { maintenance.RunQuarantineSweep(ctx, db, log, reg, webhooksSvc) })
		go supervise.Loop(ctx, log, reg, "enrollment_token_sweep", func(ctx context.Context) { maintenance.RunEnrollmentTokenSweep(ctx, db, log, reg) })
		go supervise.Loop(ctx, log, reg, "signup_sweep", func(ctx context.Context) { maintenance.RunSignupSweep(ctx, db, log, reg) })
		// Retrieved files are deleted when they expire. Idempotent, so safe
		// on every replica; nil-safe without a key encryption key.
		go supervise.Loop(ctx, log, reg, "itops_svc_run", func(ctx context.Context) { itopsSvc.Run(ctx) })
		// Coverage gaps: a notice when a device newly stops being fully
		// protected. Claims each notice atomically, so safe on every replica.
		go supervise.Loop(ctx, log, reg, "coverage_sweep", func(ctx context.Context) { maintenance.RunCoverageSweep(ctx, db, notifySvc, log, reg) })
		// Dynamic device groups (0571), re-evaluated every ten minutes.
		go supervise.Loop(ctx, log, reg, "dynamic_group_sweep", func(ctx context.Context) { maintenance.RunDynamicGroupSweep(ctx, db, log, reg) })
		go supervise.Loop(ctx, log, reg, "instance_sweep", func(ctx context.Context) { maintenance.RunInstanceSweep(ctx, db, log, reg) })
		go supervise.Loop(ctx, log, reg, "discovery_sweep", func(ctx context.Context) { maintenance.RunDiscoverySweep(ctx, db, sealer, notifySvc, log, reg) })
		// PRD 39 / 4-5: apply device answers to remediation commands,
		// escalate data owners past their deadline, run the insider-risk
		// detectors (indicators for review only, Rule 23). Safe on every
		// replica.
		go supervise.Loop(ctx, log, reg, "dlpfollow_up_sweep", func(ctx context.Context) { maintenance.RunDLPFollowUpSweep(ctx, db, notifySvc, log, reg) })
		go supervise.Loop(ctx, log, reg, "partner_usage_sweep", func(ctx context.Context) { maintenance.RunPartnerUsageSweep(ctx, db, log, reg) })
		go supervise.Loop(ctx, log, reg, "dead_letter_purge", func(ctx context.Context) { maintenance.RunDeadLetterPurge(ctx, db, log, reg) })
		// --- gaps-p3 --- exception requests expire (GA10).
		go supervise.Loop(ctx, log, reg, "request_expiry_sweep", func(ctx context.Context) { maintenance.RunRequestExpirySweep(ctx, db, log, reg) })
		// Stricter-on-repeat: opens a 24-hour block when one user's justified
		// overrides of one rule reach the tenant's threshold. Off for every
		// tenant until an owner switches it on; each block is claimed by an
		// atomic upsert, so safe on every replica.
		if bundleSvc != nil {
			go supervise.Loop(ctx, log, reg, "strict_repeat_sweep", func(ctx context.Context) { maintenance.RunStrictRepeatSweep(ctx, db, bundleSvc, notifySvc, log, reg) })
		}
		if cfg.tenancy != "single" {
			maintenance.TicketingPlanAllows = func(ctx context.Context, tenantID uuid.UUID) bool {
				return billing.TenantAllows(ctx, db, tenantID, billing.FeatureTicketing)
			}
		}
		go supervise.Loop(ctx, log, reg, "escalation_sweep", func(ctx context.Context) {
			maintenance.RunEscalationSweep(ctx, db, log, reg, mailSvc, consoleURL, sealer, siem.ReachFor(cfg.tenancy), notifySvc)
		})
		go supervise.Loop(ctx, log, reg, "automation_svc_run", func(ctx context.Context) { automationSvc.Run(ctx) })
		// Script runs: settle targets whose signed job expired unanswered,
		// and clear output past each workspace's retention. Plain updates
		// guarded by their own predicates, so safe on every replica.
		go supervise.Loop(ctx, log, reg, "scripts_sweeps", func(ctx context.Context) { scripts.RunSweeps(ctx, db, log) })

		go supervise.Loop(ctx, log, reg, "fleet_gauges", func(ctx context.Context) { maintenance.RunFleetGauges(ctx, db, log, reg) })
		// gaps-p8 (GC2): the daily audit chain check behind the Audit log's
		// "chain checked" stat. Read-only on the log.
		go supervise.Loop(ctx, log, reg, "audit_verify_sweep", func(ctx context.Context) {
			maintenance.RunAuditVerifySweep(ctx, db, log, reg, func(ctx context.Context, tenantID uuid.UUID, detail string) {
				notifySvc.Emit(ctx, tenantID, notify.AuditChainBroken, notify.Payload{
					Title: "Audit chain does not verify",
					Body:  "The daily check of the audit hash chain failed. " + detail,
					Link:  "/audit",
				})
			})
		})
		// Account clocks: dunning steps, read-only marks, day-30 suspension,
		// then one email for a trial window or a dunning step. A nil mailer
		// still advances the clocks and claims no notice.
		go supervise.Loop(ctx, log, reg, "account_sweep", func(ctx context.Context) { maintenance.RunAccountSweep(ctx, db, mailSvc, log, reg) })
		// Period ends: pending downgrades take effect, cancellations complete,
		// renewals are invoiced -- through the provider the deployment chose,
		// manual by default (records what is owed, charges nothing), dry-run
		// when a simulated gateway is wired in. The metered add-on invoice
		// goes out beside the seat one, priced from the live sheet and with
		// the platform kill switch applied -- so a superadmin's edit shows
		// on the next pass, not the one at startup. SaaS only: on-prem the
		// licence grant is the authority and there is no live sheet to read.
		// Also safe on every replica: a tenant rolled by one is no longer
		// due for the next.
		var metering *billing.Metering
		if cfg.tenancy != "single" {
			metering = &billing.Metering{
				Prices: func(ctx context.Context) billing.PriceSource {
					// The live sheet, re-read every pass: a superadmin's
					// price edit shows on the next invoice, not the one
					// at startup. A read failure falls back to the
					// compiled-in placeholder, the same direction the
					// request path takes.
					rows, err := db.ListFeaturePrices(ctx)
					if err != nil {
						return billing.CataloguePrices{}
					}
					out := make([]billing.TablePrice, 0, len(rows)+1)
					for _, r := range rows {
						out = append(out, billing.TablePrice{
							Product: billing.Product(r.Product), Feature: billing.Feature(r.Feature), Paise: r.PricePaise,
						})
					}
					return billing.NewTablePriceSource(out)
				},
				Kills: func(ctx context.Context) billing.KillSet {
					// The platform kill switch, for the reason the usage
					// page applies it: a killed feature is withheld
					// before it is metered, so it produces no line at
					// all. Fail open, the same direction the request
					// path takes.
					rows, err := db.ListKillSwitches(ctx)
					if err != nil {
						return billing.KillSet{}
					}
					pairs := map[billing.Product][]billing.Feature{}
					for _, k := range rows {
						pairs[billing.Product(k.Product)] = append(pairs[billing.Product(k.Product)], billing.Feature(k.Feature))
					}
					return billing.NewKillSet(pairs)
				},
			}
		}
		go supervise.Loop(ctx, log, reg, "billing_period_sweep", func(ctx context.Context) { billing.RunPeriodSweep(ctx, db, log, paymentProvider, metering) })
	}

	// The promoter walks rollouts through the rings. Also safe on every
	// replica: AdvanceRollout takes a row lock, so two promoters cannot skip a
	// ring between them. The service is constructed for every role (the console
	// reads it), but promotion is a console-driven sweep, so only api/combined
	// run its goroutine.
	rolloutSvc := rollout.New(db, time.Now).WithNotifier(notifySvc)
	rolloutSvc.SetWebhooks(webhooksSvc)
	if bundleSvc != nil {
		rolloutSvc.SetOnAdvance(bundleSvc.Notifier().NotifyTenant)
		bundleSvc.SetDatasetDroppedAlert(func(ctx context.Context, tenantID uuid.UUID, names []string) {
			notifySvc.Emit(ctx, tenantID, notify.DatasetDropped, notify.Payload{
				Title: "A publish is missing a dataset",
				Body:  "These datasets are named by a policy and are not in the catalog, so those conditions cannot match: " + strings.Join(names, ", "),
				Link:  "/datasets",
			})
		})
	}
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "rollout_svc_run", func(ctx context.Context) { rolloutSvc.Run(ctx, log) })
	}

	// Agent self-update through the same rings. The releases are the
	// agent-dist directory the installer is served from; offers are signed
	// with the tenant's bundle signing key, so without key management
	// (bundleSvc nil) the fleet's versions are shown and nothing can start.
	var agentSigner agentupdate.Signer
	if bundleSvc != nil {
		agentSigner = bundleSvc
	}
	if err := agentversion.SetPlatformMinimum(cfg.minAgentVersion); err != nil {
		return fmt.Errorf("-min-agent-version %q: %w", cfg.minAgentVersion, err)
	}
	if cfg.minAgentVersion != "" {
		log.Info("minimum supported agent version", "version", cfg.minAgentVersion)
	}
	agentUpdateSvc := agentupdate.New(db, agentupdate.NewCatalog(cfg.agentDistDir), agentSigner, time.Now).
		WithNotifier(notifySvc)
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "agent_update_svc_run", func(ctx context.Context) { agentUpdateSvc.Run(ctx, log) })
	}

	var oidcSvc *oidc.Service
	switch {
	case sealer == nil:
		log.Warn("DLP_CA_KEK is not set; single sign-on is unavailable")
	case cfg.baseURL == "":
		log.Warn("-base-url is not set; single sign-on is unavailable (the redirect URI cannot be built)")
	default:
		oidcSvc = oidc.New(db, sealer, cfg.baseURL, time.Now)
		log.Info("single sign-on available", "redirect_uri", cfg.baseURL+oidc.RedirectPath)
	}

	googleSvc, err := googleSignInFrom(cfg.google, sealer, cfg.baseURL, log)
	if err != nil {
		return err
	}

	simulateSvc := simulate.New(db, time.Now)

	// The Compliance Center answers "are we meeting this control" from the
	// system's own data, so it needs nothing but the store.
	complianceSvc := compliance.New(
		compliance.NewRegistry(compliance.StoreProbes(db, time.Now, sealer,
			func() int { return contentInfo.Version })...), log)

	// The daily point-in-time record. Safe on every replica: the unique
	// constraint on (tenant, date) refuses the second write, so there is no lease
	// to hold for a job whose only risk is running twice.
	snapshotter := compliance.NewSnapshotter(db, complianceSvc, time.Now, log, reg)
	// The compliance snapshot serves the console's Compliance Center, so its
	// tick runs on api/combined only. The snapshotter object is still passed to
	// the console api below; only its goroutine is role-gated.
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "snapshotter_run", func(ctx context.Context) { snapshotter.Run(ctx, log) })
	}

	// Compliance report packs (Reports > Report packs): generated on demand
	// through the API and on schedule by this pass. Safe on every replica: a
	// due schedule is claimed by moving its next run forward in the statement
	// that selects it, so each run happens once. Console-serving roles only,
	// like the snapshot it reads.
	reportPackSvc := reportpack.New(db, complianceSvc, reportpack.Options{
		Mail: mailSvc, Log: log, Metrics: reg, ConsoleURL: consoleURL, Sealer: sealer,
	})
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "report_pack_svc_run", func(ctx context.Context) { reportPackSvc.Run(ctx, log) })
	}

	// Reports (PRD 19): saved reports' schedules ride the report-pack
	// machinery -- the same claim-once pass, cadences, signing key and link
	// tokens. Built here so the schedule pass and the API share one
	// instance; its pass is started below, once the patch control plane
	// (which the missing-updates report reads) is wired.
	reportsSvc := reports.New(db, reports.Options{
		Mail: mailSvc, Log: log, Metrics: reg, ConsoleURL: consoleURL, Signer: reportPackSvc,
	})

	// Retention. Also safe on every replica and also without a lease: deleting a
	// row a second sweeper already deleted is not an error, and the batches are
	// taken with `for update skip locked` so two of them do disjoint work rather
	// than queueing behind each other. See internal/server/retention. It is a
	// console-driven policy sweep, so it runs on api/combined only.
	sweeper := retention.NewSweeper(db, time.Now, log, reg)
	if cfg.tenancy != "single" {
		// Starter keeps 30 days of events and evidence; incidents are never
		// cut by a plan. The private edition keeps what it configures.
		sweeper.WithPlanCap(func(ctx context.Context, tenantID uuid.UUID) int {
			return billing.TenantRetentionCap(ctx, db, tenantID)
		})
	}
	// The log lake, when enabled. The sink (writer) runs where events arrive;
	// the lake sweep rides the retention sweeper's pass so there is one
	// retention schedule and one set of plan-capped windows; the reader serves
	// the console API.
	var lakeSink *lake.Sink
	var lakeReader lake.Source
	if cfg.lakeEnabled {
		if r.RunsIngest() {
			var stopLake func()
			lakeSink, stopLake = startLakeSink(cfg, objStore, db.DataResidency, log, reg)
			// Deferred, so it runs after the listeners have drained below.
			defer stopLake()
		}
		if r.ServesConsole() {
			lakeReader = lake.NewObjectScanner(objStore)
			sweeper.WithLake(lake.NewSweeper(objStore, time.Now, log, reg, lakeAudit(db)).Tenant)
		}
		log.Info("log lake enabled", "mode", cfg.lakeMode, "role", cfg.role)
	}
	// The activity archive, when enabled: written where agents upload, swept
	// by the same retention pass, under the same legal hold.
	var activityArchive agentapi.ActivityArchive
	if cfg.activityArchive {
		if r.RunsIngest() {
			activityArchive = activity.NewArchive(objStore, lakeNode(cfg),
				objstore.NewPinGuard(cfg.region, db.DataResidency, 0))
		}
		if r.ServesConsole() {
			sweeper.WithActivity(activity.NewSweeper(objStore, time.Now, log, lakeAudit(db)).Tenant)
		}
		log.Info("activity archive enabled", "role", cfg.role)
	}
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "sweeper_run", func(ctx context.Context) { sweeper.Run(ctx, log) })
	}

	// Exact data matching needs a sealer for the per-dataset salt, so it is only
	// available where key management is configured.
	var datasetSvc *dataset.Service
	if sealer != nil {
		datasetSvc = dataset.New(db, sealer, time.Now)
		if bundleSvc != nil {
			bundleSvc.WithDatasets(datasetSvc)
		}
	} else {
		log.Warn("DLP_CA_KEK is not set; exact data matching is unavailable")
	}

	// Document fingerprints need a sealer for the per-fingerprint salt too --
	// the same condition datasets follows, and for the same reason.
	var fingerprintSvc *fingerprintsvc.Service
	if sealer != nil {
		fingerprintSvc = fingerprintsvc.New(db, sealer, time.Now)
		if bundleSvc != nil {
			bundleSvc.WithFingerprints(fingerprintSvc)
		}
	} else {
		log.Warn("DLP_CA_KEK is not set; document fingerprinting is unavailable")
	}

	// The patch control plane: intake, approval, staged rollout and
	// verification over the patch_* tables. Folded into this binary as a
	// constructed module rather than a separate pmserver, so the patch role is
	// structurally part of dssone-server. It needs two things, for the same
	// reasons datasets and fingerprints do -- a sealer for the deployment-wide
	// bundle-signing key, and somewhere to keep the approved binaries. Missing
	// either leaves patchSvc nil, which the api role treats exactly as "this
	// feature is not configured". "Somewhere to keep the binaries" is the
	// object store when one is configured (the hosted service's S3, or the fs
	// object store), else the -patch-repo-dir fallback. The agent listener
	// serves downloads from it; the console HTTP surface lands in a later phase.
	patchMode, patchTTL, err := patchDelivery(cfg)
	if err != nil {
		return err
	}
	patchMaxBundle, patchVendorRoots, err := patchIntake(cfg)
	if err != nil {
		return err
	}
	var patchSvc *patchsvc.Service
	// Patch packages live on the endpoints: each device downloads from the
	// vendor (or a site relay or peer) and keeps the package itself. The
	// server stores no payloads unless an object store or -patch-repo-dir is
	// configured, which only manual package imports and site mirrors use; the
	// control plane (catalogue, approvals, rings, deployments, verification,
	// inventory) needs neither.
	switch {
	case !cfg.patchEnabled:
		log.Info("patch control plane disabled by -patch=false / DLP_PATCH_ENABLED=false")
	case sealer == nil:
		log.Warn("DLP_CA_KEK is not set; the patch control plane is disabled")
	default:
		var patchObjects objstore.Store
		patchBackend := "none (endpoints download from the vendor)"
		if objStore != nil || cfg.patchRepoDir != "" {
			patchObjects, patchBackend, err = patchContentStore(cfg, objStore)
			if err != nil {
				return fmt.Errorf("open patch content store: %w", err)
			}
		}
		patchSvc, err = patchsvc.New(db, patchObjects, sealer, patchsvc.Options{
			Now:          time.Now,
			DownloadMode: patchMode,
			PresignTTL:   patchTTL,
			// A dispatched assignment or an admin install trigger wakes the
			// device's command long-poll, the same wake-up a console command uses.
			Notify: commandsSvc.Pending().Notify,
			// Bundle intake (POST /api/v1/patch/bundles).
			QuarantineDir:          cfg.patchQuarantineDir,
			MaxBundleBytes:         patchMaxBundle,
			VendorRoots:            patchVendorRoots,
			RequireVendorSignature: cfg.patchRequireVendorSignature,
			VendorRootsFile:        cfg.patchVendorRootsFile,
			// F1: refuse object writes when a tenant pin names another region.
			HomeRegion: cfg.region,
		})
		if err != nil {
			return fmt.Errorf("start patch control plane: %w", err)
		}
		// Turns pending targets into signed `update` commands. Console roles
		// only (api/combined); the advisory lock inside the pass makes any
		// number of replicas dispatch once. Fail-safe and separate from the DLP
		// loops: a failed pass is logged and retried, and never stops them.
		if r.ServesConsole() {
			// --- gaps-p3 --- known-exploited patch notices (GA3).
			go supervise.Loop(ctx, log, reg, "notice_sweep", func(ctx context.Context) { maintenance.RunNoticeSweep(ctx, db, patchSvc, notifySvc, log, reg) })
			go supervise.Loop(ctx, log, reg, "patch_svc_dispatcher", func(ctx context.Context) { patchSvc.RunDispatcher(ctx, patchDispatchInterval) })
			// Auto-approve rules, ring promotion and the verification
			// sweeps, under their own advisory lock. A deployment that halts
			// itself is announced like any other rollout halt.
			patchSvc.SetHaltHook(func(ctx context.Context, tenantID uuid.UUID, title, body, link string) {
				notifySvc.Emit(ctx, tenantID, notify.RolloutHalted, notify.Payload{Title: title, Body: body, Link: link})
			})
			patchSvc.SetLostHook(func(ctx context.Context, tenantID uuid.UUID, endpointID, depID, detail string) {
				notifySvc.Emit(ctx, tenantID, notify.PatchLostAfterInstall, notify.Payload{
					Title: "Device lost after install",
					Body:  fmt.Sprintf("Device %s reported a successful patch install on %s but has been silent for over 48 hours.", endpointID, depID),
					Link:  "/patches/deployments/" + depID,
				})
			})
			patchSvc.SetAlertHook(func(ctx context.Context, tenantID uuid.UUID, kind, title, body, link string) {
				notifySvc.Emit(ctx, tenantID, notify.Kind(kind), notify.Payload{
					Title: title, Body: body, Link: link,
				})
			})
			// A patch install that fails for good fires patch_failed
			// workflows (PRD 18).
			patchSvc.SetEventHook(workflowsSvc.Fire)
			if cmdLine := strings.TrimSpace(cfg.patchScanCommand); cmdLine != "" {
				parts := strings.Fields(cmdLine)
				patchSvc.SetScanner(func(ctx context.Context, path string) patchsvc.ScanResult {
					sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
					args := append(append([]string{}, parts[1:]...), path)
					out, err := exec.CommandContext(sctx, parts[0], args...).CombinedOutput() // #nosec G204 -- the operator's configured command
					if err != nil {
						return patchsvc.ScanResult{
							Engine:   parts[0],
							Clean:    false,
							Findings: []string{strings.TrimSpace(string(out))},
						}
					}
					return patchsvc.ScanResult{Engine: parts[0], Clean: true}
				})
			}
			go supervise.Loop(ctx, log, reg, "patch_svc_automation", func(ctx context.Context) { patchSvc.RunAutomation(ctx, patchsvc.AutomationInterval) })
			if dir := strings.TrimSpace(cfg.patchInboxDir); dir != "" {
				go supervise.Loop(ctx, log, reg, "patch_svc_inbox_watcher", func(ctx context.Context) { patchSvc.RunInboxWatcher(ctx, dir, 15*time.Second) })
			}
		}
		log.Info("patch control plane available", "content_backend", patchBackend,
			"download_mode", patchMode, "presign_ttl", patchTTL.String())
		// An enrolling agent also pins the patch signing keys, next to the
		// bundle key, so it can verify signed patch tickets. No patch plane
		// means none are delivered and such a device refuses patch installs.
		if enrollSvc != nil {
			enrollSvc.SetPatchKeyProvider(patchKeyAdapter{svc: patchSvc})
		}
		// G-83: generated report packs sign under the same deployment Ed25519
		// key, so an auditor who pins the patch key can verify a pack the
		// deployment produced without the pack trusting anyone else. The
		// adapter reads the active key on every sign, so a rotation changes
		// what new packs sign with and old packs keep their old key's id on
		// the row.
		reportPackSvc.SetSigner(packSignerAdapter{svc: patchSvc})
	}
	if patchSvc != nil {
		reportsSvc.SetPatch(patchSvc)
	}
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "reports_svc_schedules", func(ctx context.Context) { reportsSvc.RunSchedules(ctx, log) })
	}
	// PRD Part H: the intelligence plane's analytics (behaviour baselines,
	// platform anomalies, fleet recommendations, remediation proposals).
	// Deterministic and read-only towards enforcement; safe on every
	// replica, because findings and proposals are upserts on unique keys and
	// an operator alert is claimed by the update that marks it sent.
	insightsSvc := insights.New(db, insights.Options{Notifier: notifySvc, Log: log})
	if patchSvc != nil {
		insightsSvc.SetPatches(patchSvc)
	}
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "insights_svc_run", func(ctx context.Context) {
			insightsSvc.Run(ctx, db.TenantsWithLiveDevices, func(err error) { reg.WorkerPass("insights", err) })
		})
	}
	// --- gaps-p3 --- SIEM delivery notices without a patch plane (with one,
	// the sweep started above also sends the KEV notices) (GA3).
	if patchSvc == nil && r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "notice_sweep", func(ctx context.Context) { maintenance.RunNoticeSweep(ctx, db, nil, notifySvc, log, reg) })
	}

	// Automation workflows (PRD 18): the executors act through the same
	// services the console's buttons use. The scripts service here is a second
	// instance over the same library (it only caches signing keys).
	{
		var keys scripts.KeySource
		if bundleSvc != nil {
			keys = bundleSvc
		}
		wfScripts := scripts.New(db, sealer, keys, log)
		wfScripts.SetNotifier(commandsSvc.Pending())
		workflowsSvc.SetExecutors(automation.DefaultExecutors(automation.ExecutorDeps{
			Automation: automationSvc, Scripts: wfScripts, Patch: patchSvc, ITOps: itopsSvc,
			Wake: commandsSvc.Pending().Notify,
		}))
		if r.ServesConsole() {
			// Evaluates schedules each minute and works queued runs, including
			// runs an approval released. Runs are claimed with a lease and keyed
			// uniquely, so safe on every replica.
			go supervise.Loop(ctx, log, reg, "workflows_svc_run", func(ctx context.Context) { workflowsSvc.Run(ctx) })
		}
	}
	if dir := strings.TrimSpace(cfg.auditExportDir); dir != "" && r.ServesConsole() {
		exp := &auditexport.Exporter{DB: db, Dir: dir, Log: log}
		go supervise.Loop(ctx, log, reg, "exp_run", func(ctx context.Context) { exp.Run(ctx, 5*time.Minute) })
		log.Info("audit WORM exporter enabled", "dir", dir)
	}

	// SIEM forwarding. The address policy follows the deployment: in the
	// multi-tenant service a tenant's destination URL is untrusted input to our
	// own network, and in the customer-hosted edition the collector is
	// legitimately on a private one. See internal/server/siem/guard.go.
	siemReach := siem.ReachFor(cfg.tenancy)
	siemHost := cfg.baseURL
	if u, err := url.Parse(cfg.baseURL); err == nil && u.Host != "" {
		siemHost = u.Hostname()
	}
	if siemHost == "" {
		siemHost, _ = os.Hostname()
	}
	// Safe to run on every replica. Draining a destination requires taking its
	// lease first, so two replicas cannot read from the same cursor and deliver
	// the same batch twice.
	forwarder := siem.NewForwarder(db, siemHost, siemReach, sealer)
	if cfg.tenancy != "single" {
		// Hosted workspaces get SIEM export with their plan; the private
		// edition is licensed, not billed, and always forwards.
		forwarder.WithPlanCheck(func(ctx context.Context, tenantID uuid.UUID) bool {
			return billing.TenantAllows(ctx, db, tenantID, billing.FeatureSIEM)
		})
	}
	// SIEM export is a console-configured feature, so its forwarder runs on
	// api/combined only.
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "forwarder_run", func(ctx context.Context) { forwarder.Run(ctx, log) })
	}

	// Cloud and database connectors (PRD 2.7, 1.1). The same address policy
	// as SIEM: provider answers and database hosts are outbound to places a
	// tenant chose. Safe on every replica: a sync takes the connector's
	// lease first. Console-configured, so api/combined only, like SIEM.
	connectorSvc := &connectors.Service{DB: db, Sealer: sealer, Mail: mailSvc,
		Env: &connectors.Env{Reach: siemReach}}
	if r.ServesConsole() {
		connectorWorker := connectors.NewWorker(connectorSvc, "")
		connectorWorker.Log = log
		go supervise.Loop(ctx, log, reg, "connector_worker_run", func(ctx context.Context) { connectorWorker.Run(ctx) })
	}

	// Connected tools (PRD Part D 20): EDR, hypervisors and the Zabbix
	// health push. The same address policy again; safe on every replica,
	// because a connection is claimed by the statement that schedules its
	// next run. Console-configured, so api/combined only.
	if r.ServesConsole() {
		toolSvc := &integrations.Service{DB: db, Sealer: sealer, Reach: siemReach, Log: log}
		go supervise.Loop(ctx, log, reg, "tool_svc_run", func(ctx context.Context) { toolSvc.Run(ctx) })
	}

	// The public status page's probes and its five-minute sampling tick. Safe
	// on every replica: a sample is keyed by the minute, so replicas agree
	// rather than duplicate. The same instance serves GET /api/v1/status, so
	// the page and the history are built from one set of probes.
	statusOpt := status.Options{
		ConsoleDir: cfg.consoleDir, SignerLoaded: bundleSvc != nil, Region: cfg.region,
	}
	if oidcSvc != nil {
		statusOpt.Discover = oidcSvc.CheckIssuer
	}
	statusSvc := status.New(db, statusOpt)
	// The public status page is served from the console surface, so its
	// sampling tick runs on api/combined only; the service is still passed to
	// the console api below.
	if r.ServesConsole() {
		go supervise.Loop(ctx, log, reg, "status_svc_run", func(ctx context.Context) { statusSvc.Run(ctx, log, reg) })
	}
	if cfg.statusAdminToken == "" {
		log.Info("-status-admin-token is not set; status incidents cannot be posted")
	}

	// The console/admin/superadmin surface. Built only for roles that serve the
	// console (api and combined); an ingest-only process never constructs this
	// mux and serves the health probe on its primary listener instead. handler
	// stays nil for ingest; the primary listener below picks its handler by role.
	var handler http.Handler
	if r.ServesConsole() {
		// The origin the one-line agent installer is served from, which is where
		// the scripts download the agent: the console's bare origin, not its path.
		var installerOrigin string
		if cfg.agentDistDir != "" {
			if installerOrigin = api.InstallCommandOrigin(cfg.baseURL); installerOrigin == "" {
				return errors.New("-agent-dist-dir needs -base-url set to the console's bare origin, e.g. https://one.example.com")
			}
		}
		consoleOpts := api.Options{
			BaseContext:        ctx,
			Auth:               verifier,
			Enrollment:         enrollSvc,
			Bundles:            bundleSvc,
			Webhooks:           webhooksSvc,
			BreakGlass:         breakGlassSvc,
			Commands:           commandsSvc,
			OIDC:               oidcSvc,
			GoogleSignIn:       googleSvc,
			Mailer:             mailSvc,
			Notify:             notifySvc,
			Automation:         automationSvc,
			Insights:           insightsSvc,
			Simulate:           simulateSvc,
			Rollouts:           rolloutSvc,
			AgentUpdates:       agentUpdateSvc,
			AgentDistDir:       cfg.agentDistDir,
			Datasets:           datasetSvc,
			Fingerprints:       fingerprintSvc,
			Patch:              patchSvc,
			Sealer:             sealer,
			Compliance:         complianceSvc,
			Snapshotter:        snapshotter,
			ReportPacks:        reportPackSvc,
			Reports:            reportsSvc,
			Licensing:          licenseSvc,
			Content:            contentInfo,
			SIEMReach:          siemReach,
			SIEMHost:           siemHost,
			Connectors:         connectorSvc,
			AgentURL:           cfg.agentURL,
			InstallerURL:       installerOrigin,
			DevTokenEnabled:    cfg.devPrincipal != "",
			SingleTenant:       cfg.tenancy == "single",
			ConsoleURL:         consoleURL,
			SelfServeSignup:    cfg.selfServeSignup && cfg.tenancy != "single",
			AgentPush:          cfg.agentPush,
			Environment:        cfg.environment,
			Metrics:            reg,
			Log:                log,
			HSTSMaxAge:         cfg.hstsMaxAge,
			Version:            version,
			Commit:             commit,
			ObjectStoreBackend: cfg.objectStoreBackend,
			ObjectStoreBucket:  cfg.objectStoreS3Bucket,
			// The support bundle reads the recent-log ring and the breakers;
			// the job runner is run below, once the server has registered its
			// handlers on it.
			LogRing:  serverLogRing,
			Breakers: breaker.Default,
			Jobs:     jobs.New(db, reg, log),

			// The public status page and who may post incidents to it.
			Status:           statusSvc,
			StatusAdminToken: cfg.statusAdminToken,

			// The provider behind the billing ledger and its webhook ingress,
			// the same instance the period sweep above runs through, so a
			// receipt the sweep records and a callback the gateway posts both
			// key on one reference. Manual by default; see -payment-provider.
			PaymentProvider: paymentProvider,
		}
		// Set outside the literal so the aligned block above stays as it was.
		consoleOpts.ExtensionUpdateURL = api.ExtensionUpdateURLFor(cfg.agentDistDir, installerOrigin)
		consoleOpts.PlatformAdminToken = cfg.platformAdminToken
		consoleOpts.Tamper = tamperSvc
		consoleOpts.Exceptions = exceptionsSvc
		consoleOpts.ITOps = itopsSvc
		consoleOpts.Workflows = workflowsSvc
		consoleOpts.Remote = remoteSvc
		consoleOpts.PlatformOperators = strings.Split(cfg.platformOperators, ",")
		// Licence governance is on-prem (single-tenant) only. There the signed
		// licence is the authority on entitlement and prices, not a live catalogue:
		// the superadmin plane reads prices from the grant and refuses catalogue/
		// entitlement writes. A licensed *multi-tenant* deployment must keep the DB-
		// catalogue path -- flipping it to licence-governed would make one tenant's
		// licence speak for every tenant -- so the gate is cfg.tenancy == "single".
		// licenseSvc is a typed nil on an unlicensed service, where DLPGrant reports
		// false and the api layer keeps the DB-catalogue path anyway. See
		// internal/server/api/pricesource.go.
		if grant, ok := licenseSvc.DLPGrant(); ok && cfg.tenancy == "single" {
			consoleOpts.LicenceGoverned = true
			consoleOpts.LicenceGrant = grant

			// The signed-bundle feature compilation must read the same authority as
			// the api layer on-prem: on a fresh on-prem install tenant_entitlements
			// is empty, so the bundle service reads entitlement from the grant
			// instead (the twin of entsource.go). Build the per-product allowed-
			// feature map from every product the licence grants -- dlp always,
			// patcher when a dslic2 grant for it is loaded -- and only for a
			// single-tenant deployment, never multi-tenant. Guarded by bundleSvc !=
			// nil, mirroring the gated LicenceGoverned wiring above.
			if bundleSvc != nil {
				grants := map[string][]string{}
				for _, product := range []string{license.ProductDLP, license.ProductPatcher} {
					if g, ok := licenseSvc.GrantFor(product); ok {
						grants[product] = g.AllowedFeatures()
					}
				}
				bundleSvc.WithLicenceGrant(grants)
			}
		}
		// A bad CIDR is a startup error, not a warning: a deployment that meant
		// to trust its load balancer and silently trusts nothing would throttle
		// every tenant behind it as one source.
		if consoleOpts.TrustedProxies, err = api.ParseTrustedProxies(cfg.trustedProxies); err != nil {
			return fmt.Errorf("-trusted-proxies: %w", err)
		}
		if len(consoleOpts.TrustedProxies) == 0 {
			log.Info("-trusted-proxies is not set; X-Forwarded-For is ignored and the peer address is the client")
		}
		// The Outlook add-in's checks are recorded through the same ingest
		// pipeline as an agent's events, lake included.
		mailIngest := ingest.New(db, time.Now, reg).WithNotifier(notifySvc)
		mailIngest.SetWebhooks(webhooksSvc)
		if lakeSink != nil {
			mailIngest.SetLake(lakeSink, cfg.lakeMode)
		}
		consoleOpts.MailRecorder = mailIngest
		consoleAPI := api.New(db, consoleOpts)
		// Rolling node maintenance runs advance on console replicas; each
		// step holds its run's row lock, so replicas do not double-step.
		go supervise.Loop(ctx, log, reg, "console_api_maintenance_sweep", func(ctx context.Context) { consoleAPI.RunMaintenanceSweep(ctx, 30*time.Second) })
		// The approval workflow engine's sweep (PRD 17): engine rows for new
		// endpoint requests, expiry, SLA reminders and escalation, and rows
		// whose change or endpoint request ended on its own. Each request is
		// locked while handled, so safe on every replica.
		go supervise.Loop(ctx, log, reg, "console_api_flow", func(ctx context.Context) { consoleAPI.Flow().Run(ctx, time.Minute, store.FlowSourceStatusTx) })
		// The durable background jobs (support bundles today) and the job and
		// patch queue depth gauges. Safe on every replica: jobs are leased.
		go supervise.Loop(ctx, log, reg, "console_api_jobs", func(ctx context.Context) { consoleAPI.Jobs().Run(ctx) })
		go supervise.Loop(ctx, log, reg, "run_reliability_housekeeping", func(ctx context.Context) { runReliabilityHousekeeping(ctx, db, reg, log) })
		// The daily posture snapshot behind the Overview's "up N points this
		// week" (G2). Console roles only, like the compliance snapshot; safe
		// on every replica (unique tenant/day key).
		go supervise.Loop(ctx, log, reg, "console_api_posture_snapshots", func(ctx context.Context) { consoleAPI.RunPostureSnapshots(ctx) })
		// Event-stream pushes, the just-in-time expiry audit and the
		// stream outbox pruning (PRD 16, 20). Safe on every replica.
		go supervise.Loop(ctx, log, reg, "console_api_platform_sweeps", func(ctx context.Context) { consoleAPI.RunPlatformSweeps(ctx) })
		// Rolling patch runs of server clusters (0572): leased per run, so
		// safe on every replica.
		go supervise.Loop(ctx, log, reg, "console_api_rolling_runs", func(ctx context.Context) { consoleAPI.RunRollingRuns(ctx) })
		// Infrastructure patching (PRD 7.10-7.16): advance approved changes
		// inside their maintenance windows. Each change is locked (skip
		// locked) while advanced, so safe on every replica.
		go supervise.Loop(ctx, log, reg, "console_api_infra_patch_sweeps", func(ctx context.Context) { consoleAPI.InfraPatch().RunSweeps(ctx) })

		// gaps-p8 (GC5): the agent listener's certificate, for Security
		// controls' "Server certificate" row, when this process has it.
		if cert, err := agentCertificate(cfg); err == nil && cert.Leaf != nil {
			consoleAPI.SetAgentServerCertificate(cert.Leaf, cfg.agentURL)
		}
		if cfg.activityArchive && objStore != nil {
			consoleAPI.WithActivity(activity.NewReader(objStore))
		}
		if lakeReader != nil {
			consoleAPI.WithLake(lakeReader, true)
		}

		handler = consoleAPI
		if cfg.consoleDir != "" {
			console, err := api.ConsoleHandler(cfg.consoleDir)
			if err != nil {
				return fmt.Errorf("serve console from %s: %w", cfg.consoleDir, err)
			}
			// The API owns its prefixes (/api/, /scim/, the probes); everything
			// else is the console's, because its router needs deep links to
			// resolve -- or, with -console-path, everything under that path, and
			// the root is the website (-site-dir) or a redirect to the console.
			var site http.Handler
			if cfg.siteDir != "" {
				if site, err = api.SiteHandler(cfg.siteDir); err != nil {
					return fmt.Errorf("serve website from %s: %w", cfg.siteDir, err)
				}
				log.Info("serving website", "dir", cfg.siteDir)
			}
			handler = api.WithConsoleAt(consoleAPI, console, site, cfg.consolePath)
			log.Info("serving console", "dir", cfg.consoleDir, "path", cfg.consolePath)
		}
		if cfg.agentDistDir != "" {
			if handler, err = api.WithAgentDist(handler, cfg.agentDistDir, installerOrigin); err != nil {
				return err
			}
			log.Info("serving the agent installer", "dir", cfg.agentDistDir, "origin", installerOrigin)
		}
	}

	// The primary listener on cfg.addr. For a console role it serves the console
	// handler built above; for an ingest-only process it serves the standalone
	// health probe (GET /healthz, GET /readyz) so the container healthcheck
	// (-health-check=.../readyz) works exactly as it does for api/combined, since
	// the ingest role builds no console mux of its own.
	if handler == nil {
		handler = healthHandler(dbReadyProbe(db))
		log.Info("ingest role: serving health probe on primary listener", "addr", cfg.addr)
	}

	handler = telemetry.HTTP(handler)
	servers := []*http.Server{{
		Addr:              cfg.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}}

	// The agent mTLS listener and the ingest pipeline are the ingest role's
	// whole data surface, so they are built only for ingest/combined. An api-only
	// process serves the console and never constructs them. buildAgentListener
	// keeps its existing precondition (a sealer via enrollSvc and -agent-cert/
	// -agent-key); it still returns a nil server when -agent-addr is unset.
	if r.RunsIngest() {
		ingestSvc := ingest.New(db, time.Now, reg).WithNotifier(notifySvc)
		ingestSvc.SetWebhooks(webhooksSvc)
		// Match evidence is sealed under the deployment key at rest.
		ingestSvc.SetEvidenceSealer(sealer)
		if lakeSink != nil {
			ingestSvc.SetLake(lakeSink, cfg.lakeMode)
		}
		// The per-tenant ingest quota. Zero leaves the ingest package's own
		// default hard cap in place; a value raises or lowers it. The soft
		// backpressure threshold (80% of the cap in effect) is always active
		// and adds a Retry-After header and a metric for tenants above it,
		// even with the flag unset. The counter is shared across replicas.
		if cfg.ingestMaxEventsPerMinute > 0 {
			ingestSvc.SetIngestQuota(cfg.ingestMaxEventsPerMinute, 0)
		}

		agentSrv, err := buildAgentListener(cfg, db, enrollSvc, bundleSvc, ingestSvc, commandsSvc, webhooksSvc, patchSvc, log, reg, notifySvc, tamperSvc, exceptionsSvc, itopsSvc, activityArchive)
		if err != nil {
			return err
		}
		if h, ok := agentSrvHandler(agentSrv); ok {
			h.SetRemote(remoteSvc)
		}
		if agentSrv != nil {
			agentSrv.Handler = telemetry.HTTP(agentSrv.Handler)
			servers = append(servers, agentSrv)
		}
	}

	// The metrics port is its own listener, never the console's and never the
	// agent's.
	//
	// The console port is reachable by anyone who can reach the product, and the
	// agent port is reachable by the fleet. /metrics is an operations surface: it
	// says how much traffic there is, which routes error, how deep the database
	// pool is. Bind it where the scraper is and nowhere else -- and because it
	// has no authentication of its own, leaving it unset is the default.
	if cfg.metricsAddr != "" {
		mmux := http.NewServeMux()
		handler := metrics.Handler(reg)
		if cfg.metricsToken != "" {
			handler = metrics.TokenAuthMiddleware(cfg.metricsToken)(handler)
			log.Info("metrics authentication enabled")
		}
		mmux.Handle("GET /metrics", handler)
		servers = append(servers, &http.Server{
			Addr:              cfg.metricsAddr,
			Handler:           mmux,
			ReadHeaderTimeout: 10 * time.Second,
			WriteTimeout:      30 * time.Second,
		})
		log.Info("serving metrics", "addr", cfg.metricsAddr)
	}

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *http.Server) {
			kind := "console"
			if srv.TLSConfig != nil {
				kind = "agent-mtls"
			}
			log.Info("listening", "addr", srv.Addr, "listener", kind,
				"role", cfg.role, "tenancy", cfg.tenancy, "version", version, "commit", commit)

			var err error
			if srv.TLSConfig != nil {
				// Certificates come from TLSConfig, so the file arguments are empty.
				err = srv.ListenAndServeTLS("", "")
			} else {
				err = srv.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(srv)
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		// Drain in-flight requests rather than cutting them off: an interrupted
		// write leaves an incident half-created, or a certificate signed and
		// unrecorded.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()

		var firstErr error
		for _, srv := range servers {
			if err := srv.Shutdown(shutdownCtx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
}

// buildSealer opens the deployment key, or returns nil when there is none.
//
// One key protects every secret the platform holds at rest: tenant CA private
// keys, bundle signing keys, EDM dataset salts, SIEM secrets, IdP client
// secrets. Without it those features are off rather than sealed under a default,
// which would be worse than not offering them.
func buildSealer(reg *metrics.Registry) (pki.Sealer, error) {
	return sealerFrom(currentKey, reg)
}

// keySlot names the environment a sealer is configured from. Two slots exist so
// that -rekey can hold the current key and the next one at the same time, and
// each slot can be filled either way -- a locally held key or the customer's own
// key manager. Rotating between the two directions is the migration path onto
// customer-managed keys, and off it again.
type keySlot struct {
	kek string // a base64 32-byte key held by this process
	kms string // prefix of the key-manager variables
}

var (
	currentKey = keySlot{kek: "DLP_CA_KEK", kms: "DLP_KMS"}
	nextKey    = keySlot{kek: "DLP_CA_KEK_NEXT", kms: "DLP_KMS_NEXT"}
)

// sealerFrom builds whichever sealer this slot is configured for, or nil when it
// is not configured at all.
// secretFrom reads a secret from a variable, or from the file named by that
// variable with _FILE appended.
//
// The file form is what a container platform actually offers. Docker secrets,
// Kubernetes secret volumes and a Vault Agent sidecar all present a secret as a
// file; passing it through the environment instead means it is visible to
// anything that can read /proc on the host, and `docker inspect` prints it to
// everyone in the docker group -- which in a bank is a team, not a person.
//
// Both set is an error rather than a precedence rule, for the same reason two
// keys are: the question "which value is in force" must have one answer.
func secretFrom(variable string) (string, error) {
	inline := os.Getenv(variable)
	path := os.Getenv(variable + "_FILE")
	switch {
	case inline != "" && path != "":
		return "", fmt.Errorf("both %s and %s_FILE are set; use one", variable, variable)
	case path != "":
		raw, err := os.ReadFile(path) // #nosec G703 -- a file the operator named on the command line
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", variable, err)
		}
		// Trailed newlines are what every editor and every `echo` adds, and a
		// key that fails to decode because of one is a bad first hour.
		return strings.TrimSpace(string(raw)), nil
	default:
		return inline, nil
	}
}

func sealerFrom(slot keySlot, reg *metrics.Registry) (pki.Sealer, error) {
	encoded, err := secretFrom(slot.kek)
	if err != nil {
		return nil, err
	}
	addr := os.Getenv(slot.kms + "_ADDR")
	backend := strings.ToLower(strings.TrimSpace(os.Getenv(slot.kms + "_BACKEND")))
	useKMS := addr != "" || backend == "aws"

	// Both is a hard error, never a precedence rule. "Which key is this
	// deployment actually on" has to have exactly one answer, and the failure
	// mode of picking one silently is a database half-sealed under each -- the
	// same unrecoverable state the deployment-key check exists to prevent.
	if encoded != "" && useKMS {
		return nil, fmt.Errorf("both %s and a managed key manager (%s_ADDR or %s_BACKEND) are set; a deployment has one key, "+
			"not two — use -rekey to move between them", slot.kek, slot.kms, slot.kms)
	}

	switch {
	case useKMS:
		return kmsSealer(slot, reg)
	case encoded != "":
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("%s must be base64: %w", slot.kek, err)
		}
		return pki.NewAESSealer(key)
	default:
		return nil, nil
	}
}

func kmsSealer(slot keySlot, reg *metrics.Registry) (pki.Sealer, error) {
	env := func(suffix string) string { return os.Getenv(slot.kms + suffix) }

	timeout := kms.DefaultTimeout
	if raw := env("_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("%s_TIMEOUT: %w", slot.kms, err)
		}
		timeout = d
	}

	backend := strings.ToLower(strings.TrimSpace(env("_BACKEND")))
	if backend == "" {
		backend = "vault"
	}

	var wrapper pki.Wrapper
	switch backend {
	case "vault":
		client, err := kms.NewTransit(kms.Config{
			Addr:       env("_ADDR"),
			Mount:      env("_MOUNT"),
			Key:        env("_KEY"),
			Token:      env("_TOKEN"),
			TokenFile:  env("_TOKEN_FILE"),
			CACertFile: env("_CA_CERT"),
			Timeout:    timeout,
			Metrics:    reg,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", slot.kms, err)
		}
		wrapper = client
	case "aws":
		// ADDR is Vault-shaped; AWS uses REGION + KEY (+ optional ENDPOINT for
		// LocalStack / tests). Setting both ADDR and BACKEND=aws is refused so
		// an operator cannot accidentally point two protocols at one slot.
		if env("_ADDR") != "" {
			return nil, fmt.Errorf("%s_BACKEND=aws cannot be combined with %s_ADDR (Vault); unset _ADDR", slot.kms, slot.kms)
		}
		client, err := kms.NewAWS(kms.AWSConfig{
			Region:           env("_REGION"),
			KeyID:            env("_KEY"),
			AccessKeyID:      env("_ACCESS_KEY_ID"),
			SecretAccessKey:  env("_SECRET_ACCESS_KEY"),
			AccessKeyFile:    env("_ACCESS_KEY_ID_FILE"),
			SecretKeyFile:    env("_SECRET_ACCESS_KEY_FILE"),
			SessionToken:     env("_SESSION_TOKEN"),
			SessionTokenFile: env("_SESSION_TOKEN_FILE"),
			Endpoint:         env("_ENDPOINT"),
			Timeout:          timeout,
			Metrics:          reg,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", slot.kms, err)
		}
		wrapper = client
	case "azure":
		// Azure Key Vault, or a Managed HSM at *.managedhsm.azure.net: the
		// KEK stays in the vault's HSM; ADDR is the vault URL.
		client, err := kms.NewAzure(kms.AzureConfig{
			VaultURL:         env("_ADDR"),
			Key:              env("_KEY"),
			KeyVersion:       env("_KEY_VERSION"),
			TenantID:         env("_AZURE_TENANT_ID"),
			ClientID:         env("_AZURE_CLIENT_ID"),
			ClientSecret:     env("_AZURE_CLIENT_SECRET"),
			ClientSecretFile: env("_AZURE_CLIENT_SECRET_FILE"),
			TokenFile:        env("_TOKEN_FILE"),
			AuthorityHost:    env("_AZURE_AUTHORITY_HOST"),
			Timeout:          timeout,
			Metrics:          reg,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", slot.kms, err)
		}
		wrapper = client
	case "gcp":
		// Google Cloud KMS; a key with protection level HSM is Cloud HSM.
		client, err := kms.NewGCP(kms.GCPConfig{
			KeyName:         env("_KEY"),
			CredentialsFile: env("_GCP_CREDENTIALS_FILE"),
			TokenFile:       env("_TOKEN_FILE"),
			Endpoint:        env("_ENDPOINT"),
			Timeout:         timeout,
			Metrics:         reg,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", slot.kms, err)
		}
		wrapper = client
	default:
		return nil, fmt.Errorf("%s_BACKEND %q is not supported (vault, aws, azure, gcp)", slot.kms, backend)
	}
	return pki.NewEnvelopeSealer(wrapper)
}

// checkKeyManager proves the key manager answers before anything depends on it.
//
// Separate from the deployment-key check that follows, and before it, because
// the two answer different questions and an operator who has just configured a
// key manager wants them answered in that order: can I reach it at all, and then
// is it holding the key this database was sealed under. Without this, a bad
// token reads as a key mismatch, which is the one conclusion that leads somewhere
// destructive.
func checkKeyManager(ctx context.Context, sealer pki.Sealer, log *slog.Logger) error {
	env, ok := sealer.(*pki.EnvelopeSealer)
	if !ok {
		return nil // a locally held key has nothing to reach
	}
	checker, ok := env.Wrapper().(interface{ Check(context.Context) error })
	if !ok {
		return nil
	}
	if err := checker.Check(ctx); err != nil {
		return fmt.Errorf("key manager %s: %w", env.KeyName(), err)
	}
	log.Info("key manager reachable", "key", env.KeyName())
	return nil
}

// checkDeploymentKey refuses to start under a key that cannot open what sealed
// this database. See internal/server/deploykey for why that is the safe
// direction.
func checkDeploymentKey(ctx context.Context, db *store.DB, sealer pki.Sealer, cfg config, log *slog.Logger) error {
	if sealer == nil {
		// No KEK is a supported configuration: the features needing one are off
		// rather than sealed under a default. Nothing to check.
		return nil
	}

	outcome, err := deploykey.Verify(ctx, db, sealer, deploykey.Options{
		AcceptLoss: cfg.acceptKEKChange,
	})
	if err != nil {
		return err
	}

	fp := keyIdentity(sealer)
	switch outcome {
	case deploykey.Established:
		log.Info("key encryption key recorded for this database", "kek_fingerprint", fp)
	case deploykey.Replaced:
		// Loud, and at error level rather than warn. Somebody has just declared
		// every previously sealed secret unrecoverable, and that should not scroll
		// past in a deployment log looking routine.
		log.Error("KEY ENCRYPTION KEY REPLACED: everything sealed under the previous "+
			"key is permanently unreadable. Tenant CAs must be re-minted, datasets "+
			"re-uploaded, and SIEM secrets re-entered.", "kek_fingerprint", fp)
	default:
		log.Info("key encryption key verified", "kek_fingerprint", fp)
	}
	return nil
}

// keyIdentity names the key in a log line, whichever kind it is.
//
// A locally held key is named by its truncated fingerprint; a managed key has no
// fingerprint at all, and logging "unknown" there is worse than useless -- the
// operator reading that line wants to know *which* managed key this process is
// pointed at, which is exactly what the mount and key name say.
func keyIdentity(sealer pki.Sealer) string {
	if env, ok := sealer.(*pki.EnvelopeSealer); ok {
		return env.KeyName()
	}
	return deploykey.Fingerprint(fingerprintOf(sealer))
}

func fingerprintOf(sealer pki.Sealer) []byte {
	if f, ok := sealer.(pki.Fingerprinter); ok {
		return f.Fingerprint()
	}
	return nil
}

// buildEnrollment returns nil services when no key encryption key is configured.
// Without one there is nowhere safe to keep a tenant's CA private key, so the
// honest outcome is no enrollment rather than a key sealed under a default.
// loadLicense reads the entitlement, or decides the deployment does not need
// one.
//
// Required by the private edition and not by the multi-tenant service, because
// the two are licensed by entirely different means: the customer-hosted
// installation is the thing being sold as a unit, and in the service we are the
// operator and entitlement is the billing system's problem. Requiring one
// everywhere would mean every development build and every test fixture needed a
// signed file; requiring one nowhere would mean the feature is decoration.
//
// A licence that is present but unreadable is fatal in either mode. "Looks like
// a configuration problem, carry on" is how an installation runs unlicensed for
// a year, and this failure happens at start, in front of the operator who just
// installed the file.
//
// A licence that is readable and *expired* is not fatal, ever. See
// internal/server/licensing: a lapsed invoice must not stop a deployment from
// protecting data.
func loadLicense(ctx context.Context, db *store.DB, cfg config,
	deployment store.Deployment, log *slog.Logger) (*licensing.Service, error) {

	path := cmp.Or(cfg.licensePath, os.Getenv("DLP_LICENSE_FILE"))
	if path == "" {
		if cfg.tenancy == "single" {
			return nil, fmt.Errorf(
				"-tenancy single requires -license; ask for a licence quoting deployment id %s",
				deployment.ID)
		}
		log.Info("no licence installed; seat and expiry limits are not enforced",
			"deployment", deployment.ID)
		return nil, nil
	}

	raw, err := os.ReadFile(path) // #nosec G703 -- a file the operator named on the command line
	if err != nil {
		return nil, fmt.Errorf("read licence: %w", err)
	}
	key, source, err := license.VendorKey()
	if err != nil {
		return nil, fmt.Errorf("verify licence: %w (a development build carries no "+
			"vendor key; set %s to verify one)", err, license.VendorKeyEnv)
	}

	svc, err := licensing.Load(db, licensing.Options{
		Token:      string(raw),
		PublicKey:  key,
		Deployment: deployment,
		Now:        time.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("licence %s: %w", path, err)
	}
	// An offline renewal uploaded while running (PRD 36) outlives the file
	// on disk: the newest stored one that verifies and runs later wins.
	if renewed, err := svc.LoadStoredRenewal(ctx); err != nil {
		log.Warn("licence: stored renewals could not be read; using the licence file", "err", err)
	} else if renewed {
		log.Info("licence: using an offline renewal uploaded through the console")
	}

	st, err := svc.State(ctx)
	if err != nil {
		return nil, err
	}
	log.Info("licence",
		"id", st.ID, "customer", st.Customer, "edition", st.Edition,
		"status", st.Status, "seats", fmt.Sprintf("%d/%d", st.SeatsUsed, st.SeatsMax),
		"expires_at", st.ExpiresAt.Format(time.RFC3339),
		"bound", st.Bound, "key", license.KeyFingerprint(key), "key_source", source)

	// Diagnostic only; nothing reads it back. It is here so a support engineer
	// with a database dump and no filesystem can still say which licence was
	// installed.
	if err := db.RecordLicense(ctx, st.ID, time.Now()); err != nil {
		log.Warn("licence: could not record which licence is installed", "err", err)
	}
	return svc, nil
}

// loadContent reads the detector content pack, or decides there is none.
//
// Optional everywhere, unlike the licence, and the difference is what the two
// are. A missing licence in the private edition means an entitlement nobody can
// check; a missing content pack means the built-in detector set, which is a
// complete and working detector set that every deployment ran before packs
// existed.
//
// A pack that is present and unreadable is fatal, for the same reason a licence
// is: an operator who has just copied a content file in should find out now,
// not from a detection rate that quietly never improved.
// publishAccuracy scores the detector set against the labelled corpus and
// publishes the result as gauges, so a precision or recall regression is
// visible in the Prometheus scrape and not only in a customer report. The corpus
// is small and scored once at startup, so this costs milliseconds.
func publishAccuracy(reg *metrics.Registry, set *detection.Registry, log *slog.Logger) {
	r := accuracy.Measure(reg, set)
	if r == nil {
		return
	}
	log.Info("detection accuracy",
		"precision", r.Overall().Precision(),
		"recall", r.Overall().Recall(),
		"f1", r.Overall().F1(),
		"documents", r.Documents,
		"positives", r.PositiveDocs,
		"negatives", r.NegativeDocs)
}

func loadContent(cfg config, reg *metrics.Registry, log *slog.Logger) (token string, info api.ContentInfo, err error) {
	path := cmp.Or(cfg.contentPath, os.Getenv("DLP_CONTENT_FILE"))
	if path == "" {
		def := detection.Default()
		// The built-in set is the one most deployments run, and the one the
		// accuracy gauges and the alert rules on them are about: publishing them
		// only when a content pack is configured left the default deployment
		// with a dashboard and no series.
		publishAccuracy(reg, def, log)
		return "", api.ContentInfo{Detectors: def.IDs(), ConfidenceCeilings: def.ConfidenceCeilings()}, nil
	}
	raw, err := os.ReadFile(path) // #nosec G703 -- a file the operator named on the command line
	if err != nil {
		return "", api.ContentInfo{}, fmt.Errorf("read content pack: %w", err)
	}
	key, source, err := license.VendorKey()
	if err != nil {
		return "", api.ContentInfo{}, fmt.Errorf("verify content pack: %w (a development build carries no "+
			"vendor key; set %s to verify one)", err, license.VendorKeyEnv)
	}
	pack, err := content.Parse(key, string(raw))
	if err != nil {
		return "", api.ContentInfo{}, fmt.Errorf("content pack %s: %w", path, err)
	}
	// Built here and thrown away: the point is to fail at startup rather than in
	// a scan if the pack is signed but cannot produce a detector set.
	set, err := pack.Registry()
	if err != nil {
		return "", api.ContentInfo{}, fmt.Errorf("content pack %s: %w", path, err)
	}

	log.Info("detector content pack loaded",
		"version", pack.Version, "released", pack.Released.Format("2006-01-02"),
		"detectors", len(set.IDs()), "notes", pack.Notes, "key_source", source)
	reg.Gauge(metrics.ContentVersion,
		"Detector content pack version in use; 0 is the built-in set.", nil, float64(pack.Version))
	publishAccuracy(reg, set, log)
	return strings.TrimSpace(string(raw)),
		api.ContentInfo{Version: pack.Version, Released: pack.Released, Notes: pack.Notes,
			Detectors: set.IDs(), ConfidenceCeilings: set.ConfidenceCeilings()}, nil
}

func buildEnrollment(db *store.DB, sealer pki.Sealer, log *slog.Logger,
	reg *metrics.Registry) (*enrollment.Service, *bundle.Service, error) {
	if sealer == nil {
		log.Warn("DLP_CA_KEK is not set; agent enrollment and policy distribution are disabled")
		return nil, nil, nil
	}

	enrollSvc := enrollment.New(db, sealer, time.Now, reg)
	bundleSvc := bundle.New(db, sealer, time.Now)
	// So an enrolling agent receives the key it will pin for bundle
	// verification, over the connection the enrollment token authenticated.
	enrollSvc.SetSigningKeyProvider(bundleSvc)

	return enrollSvc, bundleSvc, nil
}

func buildAgentListener(cfg config, db *store.DB, svc *enrollment.Service,
	bundles *bundle.Service, events *ingest.Service, cmds *commands.Service,
	hooks *webhooks.Service, patch *patchsvc.Service, log *slog.Logger, reg *metrics.Registry, notifier *notify.Service,
	tamperSvc *tamper.Service, exceptionsSvc *exceptions.Service, itopsSvc *itops.Service,
	activityArchive agentapi.ActivityArchive) (*http.Server, error) {
	if cfg.agentAddr == "" {
		return nil, nil
	}
	if svc == nil {
		return nil, errors.New("-agent-addr requires DLP_CA_KEK to be set")
	}
	serverCert, err := agentCertificate(cfg)
	if err != nil {
		return nil, err
	}
	if err := agentCertCovers(serverCert, cfg.agentURL); err != nil {
		// Not fatal: it would take the console down for every workspace over a
		// setting that only breaks enrolment. Loud, so it is found at deploy time.
		log.Error("agent listener certificate and -agent-url disagree; devices will fail to enrol", "err", err)
	}

	handler := agentapi.New(svc, bundles, events, cmds, db, log, reg)
	handler.SetWebhooks(hooks)
	handler.SetNotifier(notifier)
	// Agent update binaries, from the same agent-dist directory the console
	// serves the installer from. An ingest-only process needs the flag too.
	handler.SetAgentReleases(agentupdate.NewCatalog(cfg.agentDistDir))
	handler.SetTamper(tamperSvc)
	handler.SetExceptions(exceptionsSvc)
	// Zero values leave the built-in limit in place.
	handler.SetEnrollRateLimit(cfg.agentEnrollRateWindow, cfg.agentEnrollRateLimit)
	handler.SetITOps(itopsSvc)
	handler.SetActivityArchive(activityArchive)
	// A nil *Service must not become a non-nil interface: the patch routes
	// answer 503 only while the interface itself is nil.
	if patch != nil {
		handler.SetPatch(patch)
	}
	return &http.Server{
		Addr:              cfg.agentAddr,
		Handler:           handler,
		TLSConfig:         handler.TLSConfig(serverCert),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		// Agents long-poll for policy, so this must exceed the poll timeout.
		IdleTimeout: 10 * time.Minute,
	}, nil
}

// buildVerifier defaults to rejecting everything. A control plane that starts
// with no identity provider configured must not serve tenant data to whoever
// asks; it serves health checks and 401s until it is configured properly.
func buildVerifier(ctx context.Context, db *store.DB, devPrincipal string, log *slog.Logger) (api.TokenVerifier, error) {
	if devPrincipal == "" {
		log.Warn("no identity provider configured; all authenticated console endpoints will return 401")
		return auth.Disabled{}, nil
	}

	token := os.Getenv("DLP_DEV_TOKEN")
	if token == "" {
		return nil, errors.New("-dev-principal requires DLP_DEV_TOKEN to be set")
	}

	verifier, err := auth.NewDevVerifier(ctx, db, devPrincipal, token)
	if err != nil {
		return nil, err
	}
	log.Warn("DEVELOPMENT AUTHENTICATION ENABLED: every request with the dev token acts as this principal",
		"principal", devPrincipal)
	return verifier, nil
}

// runMigrations connects as the migration role, which is not the role the server
// runs as: the request path has no DDL rights.
// validateConsolePath checks -console-path and -site-dir together: a path is
// "/" plus segments, never the API's own prefixes, and a website needs the
// console moved off the root to make room for it.
func validateConsolePath(cfg config) error {
	p := cfg.consolePath
	if p != "" {
		if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
			return fmt.Errorf("-console-path %q must start with / and not end with one (e.g. /app)", p)
		}
		for _, reserved := range []string{"/api", "/scim", "/healthz", "/readyz", "/public"} {
			if p == reserved || strings.HasPrefix(p, reserved+"/") {
				return fmt.Errorf("-console-path %q collides with the API path %s", p, reserved)
			}
		}
	}
	if cfg.siteDir != "" && p == "" {
		return errors.New("-site-dir needs -console-path: the website takes the root, so the console must move under a path")
	}
	return nil
}

func runMigrations(ctx context.Context, log *slog.Logger) error {
	url := os.Getenv("DLP_MIGRATE_DATABASE_URL")
	if url == "" {
		return errors.New("set DLP_MIGRATE_DATABASE_URL to the dlp_migrate connection string")
	}

	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(ctx)

	if err := store.Migrate(ctx, conn); err != nil {
		return err
	}
	log.Info("migrations applied")
	return nil
}

// runPreflight checks a database and exits, without starting anything.
//
// The command an operator runs after a restore, before the fleet reconnects.
// Output goes to stdout as plain lines rather than to the JSON log, because the
// audience is a person reading a terminal during a maintenance window, not a log
// aggregator.
func runPreflight(ctx context.Context, cfg config) error {
	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL and DLP_SYSTEM_DATABASE_URL): %w", err)
	}
	defer db.Close()

	sealer, err := buildSealer(nil)
	if err != nil {
		return err
	}

	// The stores are opened only when configured, so a database-only restore
	// check behaves as before and those checks report Skipped. Neither store
	// has a Close.
	var extras preflight.Extras
	objStore, err := buildObjectStore(cfg, slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		return fmt.Errorf("open object store: %w", err)
	}
	if objStore != nil {
		backend := cfg.objectStoreBackend
		if backend == "" {
			backend = "fs"
		}
		extras.Objects, extras.ObjectsName = objStore, "objectstore:"+backend
	}
	if objStore != nil || cfg.patchRepoDir != "" {
		patchStore, patchName, err := patchContentStore(cfg, objStore)
		if err != nil {
			return fmt.Errorf("open patch repository: %w", err)
		}
		extras.PatchStore, extras.PatchStoreName = patchStore, patchName
	}
	// The relay, through the same buildMail the start-up path uses -- so the
	// two cannot disagree about what is configured. -verify is the one caller
	// that passes envFallback: inside `docker compose exec server ... -verify`
	// the service's flags are not present (the manifest puts them in the
	// service's command, and exec replaces it), while the container's
	// environment carries what .env set, so the relay is reachable only
	// through DLP_SMTP_*. nil reports the check Skipped, and a relay that
	// cannot be reached or authenticated fails the preflight -- the "the code
	// never arrived" answer, one line.
	relay, _, _ := buildMail(cfg, true)
	extras.Relay = relay

	report := preflight.RunWith(ctx, db, sealer, extras)
	fmt.Print(report.String())
	if !report.OK() {
		// A non-zero exit, so a runbook step or a CI job fails rather than
		// printing a wall of text somebody skims.
		return errors.New("preflight checks failed")
	}
	return nil
}

// runRotatePatchKey rotates the deployment patch signing key and exits. The
// reason is mandatory; it is recorded inside the signed rotation document.
// Opens the database and sealer like runPreflight and runRekey; the patch
// service's own start-up loads the active key, so it must exist already.
func runRotatePatchKey(ctx context.Context, cfg config) error {
	if strings.TrimSpace(cfg.rotatePatchKeyReason) == "" {
		return errors.New("-rotate-patch-key needs -rotate-patch-key-reason, a short statement of why")
	}
	sealer, err := buildSealer(nil)
	if err != nil {
		return err
	}
	if sealer == nil {
		return errors.New("-rotate-patch-key needs DLP_CA_KEK (or a key manager): the signing key is sealed under it")
	}
	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL and DLP_SYSTEM_DATABASE_URL): %w", err)
	}
	defer db.Close()

	svc, err := patchsvc.New(db, nil, sealer, patchsvc.Options{})
	if err != nil {
		return fmt.Errorf("open patch service: %w", err)
	}
	res, err := svc.RotateSigningKey(ctx, "operator:cli", cfg.rotatePatchKeyReason, cfg.rotatePatchKeyRevokeOld)
	if err != nil {
		return fmt.Errorf("rotate patch signing key: %w", err)
	}
	fmt.Printf("rotated the patch signing key: %s -> %s (rotation seq %d)\n", res.OldKeyID, res.NewKeyID, res.Seq)
	if res.Revoked {
		fmt.Println("devices were told to stop trusting the old key")
	}
	fmt.Println("restart every API replica now: running replicas keep signing tickets with the retired key until restarted.")
	return nil
}

// runBackup dispatches one of the four backup subcommands.
//
// Backups require a sealer (DLP_CA_KEK) and the patch bundle-signing key, so
// they are only available in the private on-prem edition.  For a list or
// verify/restore, a sealer is not strictly required, but the single binary
// keeps the guard consistent.
func runBackup(ctx context.Context, cfg config, log *slog.Logger) error {
	if cfg.backupDir == "" {
		cfg.backupDir = "/var/backups/dssone"
	}

	sealer, err := buildSealer(nil)
	if err != nil {
		return err
	}

	var signer *pki.SigningKey
	if cfg.backupRun || cfg.backupList || cfg.backupExport {
		if sealer == nil {
			return errors.New("backup: DLP_CA_KEK must be configured for backup and backup-list")
		}
		// Load or create the deployment patch signing key.
		// Use the same pattern as patchsvc: open DB, load/create signing key.
		db, dbErr := store.Open(ctx, store.Config{
			AppURL:    os.Getenv("DLP_DATABASE_URL"),
			SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
		})
		if dbErr != nil {
			return fmt.Errorf("backup: open database (set DLP_DATABASE_URL): %w", dbErr)
		}
		defer db.Close()

		signer, err = loadOrCreateSigningKey(ctx, db, sealer)
		if err != nil {
			return fmt.Errorf("backup: load signing key: %w", err)
		}

		if cfg.backupRun {
			tenantID, err := uuid.Parse(cfg.backupTenantID)
			if err != nil {
				return fmt.Errorf("backup: -backup-tenant-id must be a UUID: %w", err)
			}
			// Use a fixed user for CLI-initiated backups.
			userID, err := resolveCLIOperator(ctx, db, tenantID)
			if err != nil {
				return fmt.Errorf("backup: resolve operator: %w", err)
			}
			b := backup.New(db, sealer, signer, cfg.backupDir)
			m, err := b.RunBackup(ctx, tenantID, userID)
			if err != nil {
				return err
			}
			fmt.Printf("backup created: %s (%d bytes)\n", m.BackupID, m.SizeBytes)
			return nil
		}
		if cfg.backupExport {
			tenantID, err := uuid.Parse(cfg.backupTenantID)
			if err != nil {
				return fmt.Errorf("backup: -backup-tenant-id must be a UUID: %w", err)
			}
			userID, err := resolveCLIOperator(ctx, db, tenantID)
			if err != nil {
				return fmt.Errorf("backup: resolve operator: %w", err)
			}
			b := backup.New(db, sealer, signer, cfg.backupDir)
			m, idx, err := b.RunTenantExport(ctx, tenantID, userID)
			if err != nil {
				return err
			}
			fmt.Printf("tenant export created: %s (%d bytes, %d tables, %d skipped)\n",
				m.BackupID, m.SizeBytes, len(idx.Tables), len(idx.Skipped))
			return nil
		}
		if cfg.backupList {
			if cfg.backupTenantID == "" {
				return errors.New("-backup-list needs -backup-tenant-id (or DLP_BACKUP_TENANT_ID)")
			}
			tenantID, err := uuid.Parse(cfg.backupTenantID)
			if err != nil {
				return fmt.Errorf("backup: -backup-tenant-id must be a UUID: %w", err)
			}
			b := backup.New(db, sealer, signer, cfg.backupDir)
			manifests, err := b.ListBackups(ctx, tenantID)
			if err != nil {
				return err
			}
			if len(manifests) == 0 {
				fmt.Println("no backups found")
				return nil
			}
			fmt.Printf("%-20s %-14s %-10s %s\n", "BACKUP_ID", "CREATED_AT", "STATUS", "SIZE_BYTES")
			for _, m := range manifests {
				fmt.Printf("%-20s %-14s %-10s %d\n", m.BackupID, m.CreatedAt.Format(time.RFC3339), m.Status, m.SizeBytes)
			}
			return nil
		}
	}

	if cfg.backupVerifyPath != "" {
		if sealer == nil {
			return errors.New("backup: DLP_CA_KEK must be configured for -backup-verify")
		}
		// Load signing key for verify.
		db, dbErr := store.Open(ctx, store.Config{
			AppURL:    os.Getenv("DLP_DATABASE_URL"),
			SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
		})
		if dbErr != nil {
			return fmt.Errorf("backup: open database (set DLP_DATABASE_URL): %w", dbErr)
		}
		defer db.Close()
		signer, err = loadOrCreateSigningKey(ctx, db, sealer)
		if err != nil {
			return fmt.Errorf("backup: load signing key: %w", err)
		}
		b := backup.New(db, sealer, signer, cfg.backupDir)
		res, verr := b.VerifyBackup(ctx, cfg.backupVerifyPath)
		if verr != nil {
			fmt.Printf("verify failed: %v\n", verr.Error())
			return nil
		}
		fmt.Printf("verify passed: %d bytes, checksum %s\n", res.SizeBytes, res.Checksum)
		return nil
	}

	if cfg.backupRestorePath != "" {
		if sealer == nil {
			return errors.New("backup: DLP_CA_KEK must be configured for -backup-restore")
		}
		db, dbErr := store.Open(ctx, store.Config{
			AppURL:    os.Getenv("DLP_DATABASE_URL"),
			SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
		})
		if dbErr != nil {
			return fmt.Errorf("backup: open database (set DLP_DATABASE_URL): %w", dbErr)
		}
		defer db.Close()
		signer, err = loadOrCreateSigningKey(ctx, db, sealer)
		if err != nil {
			return fmt.Errorf("backup: load signing key: %w", err)
		}
		b := backup.New(db, sealer, signer, cfg.backupDir)
		fmt.Println("restoring backup: stop the control plane and confirm")
		fmt.Printf("path: %s\n", cfg.backupRestorePath)
		fmt.Print("confirm (yes/no): ")
		var answer string
		if _, readErr := fmt.Scanln(&answer); readErr != nil {
			return readErr
		}
		if strings.ToLower(strings.TrimSpace(answer)) != "yes" {
			return errors.New("restore cancelled")
		}
		if err := b.RestoreBackup(ctx, cfg.backupRestorePath, cfg.backupPassphrase); err != nil {
			return err
		}
		fmt.Println("restore complete. verify with -verify before restarting the control plane.")
		return nil
	}
	return errors.New("specify exactly one of -backup, -backup-tenant-export, -backup-list, -backup-verify, -backup-restore")
}

// loadOrCreateSigningKey loads the deployment patch signing key from the
// database, minting a fresh one if none exists.
func loadOrCreateSigningKey(ctx context.Context, db *store.DB, sealer pki.Sealer) (*pki.SigningKey, error) {
	if sealer == nil {
		return nil, errors.New("patch: no sealer configured")
	}

	var signer *pki.SigningKey
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var public, sealedPrivate []byte
		err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&public, &sealedPrivate)
		switch {
		case err == nil:
			signer, err = pki.LoadSigningKey(ctx, public, sealedPrivate, sealer)
			return err
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("read signing key: %w", err)
		}
		// None yet: mint, seal, and insert.
		fresh, err := pki.NewSigningKey()
		if err != nil {
			return err
		}
		pub, sealed, err := fresh.Seal(ctx, sealer)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_signing_key (id, public, private)
			values ($1, $2, $3)
			on conflict do nothing`, store.NewID(), pub, sealed); err != nil {
			return fmt.Errorf("insert signing key: %w", err)
		}
		// Re-read the active row (another replica may have won).
		if err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&public, &sealedPrivate); err != nil {
			return fmt.Errorf("reread signing key: %w", err)
		}
		signer, err = pki.LoadSigningKey(ctx, public, sealedPrivate, sealer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// resolveCLIOperator finds an operator user for CLI-initiated actions within
// the tenant. It prefers a user whose email is in the environment, else the
// most recently created user in the tenant.
func resolveCLIOperator(ctx context.Context, db *store.DB, tenantID uuid.UUID) (uuid.UUID, error) {
	var userID uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Check for a platform operator email.
		email := os.Getenv("DLP_PLATFORM_ADMIN_EMAIL")
		if email == "" {
			email = os.Getenv("DLP_OPERATOR_EMAIL")
		}
		if email != "" {
			return tx.QueryRow(ctx, `select id from users where tenant_id = $1 and email = $2 limit 1`, tenantID, email).Scan(&userID)
		}
		// Fallback: most recently created user in this tenant.
		return tx.QueryRow(ctx, `select id from users where tenant_id = $1 order by created_at desc limit 1`).Scan(&userID)
	})
	return userID, err
}

// runRekey rotates the deployment key and exits.
//
// Both keys come from the environment rather than from flags, so that neither
// ends up in a shell history or a process listing.
func runRekey(ctx context.Context, log *slog.Logger) error {
	current, err := buildSealer(nil)
	if err != nil {
		return err
	}
	if current == nil {
		return errors.New("-rekey needs DLP_CA_KEK, the key this database is currently sealed under")
	}
	next, err := sealerFrom(nextKey, nil)
	if err != nil {
		return err
	}
	if next == nil {
		return errors.New("-rekey needs DLP_CA_KEK_NEXT, the key to move to " +
			`(generate one with: openssl rand -base64 32)`)
	}

	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL and DLP_SYSTEM_DATABASE_URL): %w", err)
	}
	defer db.Close()

	fmt.Printf("rotating the deployment key: %s -> %s\n",
		keyIdentity(current), keyIdentity(next))
	fmt.Println("the control plane must be stopped; a running replica still holds the old key")

	result, err := deploykey.Rekey(ctx, db, current, next, log)
	if err != nil {
		return err
	}

	fmt.Printf("re-sealed %d secret(s) across %d tenant(s)\n", result.Resealed, len(result.Tenants))
	if result.SkippedRetired > 0 {
		fmt.Printf("left %d retired key(s) alone: they no longer open and nothing loads them\n",
			result.SkippedRetired)
	}
	fmt.Println("\nnow set DLP_CA_KEK to the new key, start the control plane, and confirm with -verify.")
	fmt.Println("keep the old key until you have: it is the only way back if the rotation is reverted.")
	return nil
}

// pollPoolStats exports database pool depth.
//
// Polled rather than hooked, because pgxpool reports a snapshot and there is no
// callback to attach to. Fifteen seconds is well inside a Prometheus scrape
// interval, so the scraper never sees a stale number, and the cost is one
// struct read.
//
// Pool exhaustion is the failure mode that looks like everything being slow at
// once, and it is invisible from the outside until requests start timing out.
func pollPoolStats(ctx context.Context, db *store.DB, reg *metrics.Registry) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	report := func() {
		s := db.AppPool().Stat()
		const help = "Connections in the request-path pool, by state."
		reg.Gauge(metrics.DBPool, help, map[string]string{"state": "acquired"}, float64(s.AcquiredConns()))
		reg.Gauge(metrics.DBPool, help, map[string]string{"state": "idle"}, float64(s.IdleConns()))
		reg.Gauge(metrics.DBPool, help, map[string]string{"state": "total"}, float64(s.TotalConns()))
		reg.Gauge(metrics.DBPool, help, map[string]string{"state": "max"}, float64(s.MaxConns()))
		// Not a gauge of a moment: this is the count of callers that had to wait
		// for a connection since start. A rising rate is the early warning that
		// the pool is too small, well before anything times out.
		reg.Gauge(metrics.DBPoolWaits,
			"Acquires that had to wait for a free connection, since start.",
			nil, float64(s.EmptyAcquireCount()))
	}

	report()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			report()
		}
	}
}

// runHealthCheck probes a URL and exits.
//
// It exists because the image is built FROM scratch: there is no shell, no curl
// and no wget, so a compose or Kubernetes healthcheck has nothing to invoke
// except this binary. Shipping a shell purely to run a healthcheck would put a
// package manager and its CVE feed into an image whose entire job is to exec one
// static file.
//
// Deliberately minimal. It does not reuse the server's HTTP stack, it does not
// read the database, and it does not consult any configuration -- a probe that
// can fail for reasons of its own is a probe that restarts healthy containers.
func runHealthCheck(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return fmt.Errorf("health check %s: %w", url, err)
	}
	defer resp.Body.Close()
	// Drained so the connection can be reused and, more to the point, so a
	// server writing a long body does not see a client that hung up.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check %s: %d", url, resp.StatusCode)
	}
	fmt.Printf("ok %s\n", url)
	return nil
}

// agentSrvHandler is the agent listener's handler, for the wiring that
// follows buildAgentListener.
func agentSrvHandler(srv *http.Server) (*agentapi.Server, bool) {
	if srv == nil {
		return nil, false
	}
	h, ok := srv.Handler.(*agentapi.Server)
	return h, ok
}

// splitList reads a comma-separated environment value, dropping blanks.
func splitList(raw string) []string {
	var out []string
	for _, v := range strings.Split(raw, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// runSetupAdmin generates a one-time setup code for the first local admin
// in a single-tenant (private) deployment. The code is printed to stdout;
// it is not stored in plaintext anywhere.
func runSetupAdmin(ctx context.Context, cfg config, log *slog.Logger) error {
	if cfg.tenancy != "single" {
		return errors.New("-setup-admin requires -tenancy single (private on-prem only)")
	}
	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("setup-admin: open database (set DLP_DATABASE_URL): %w", err)
	}
	defer db.Close()

	tenant, err := db.SoleTenant(ctx)
	if err != nil {
		return fmt.Errorf("setup-admin: %w", err)
	}

	// Generate a 6-digit numeric code.
	raw := fmt.Sprintf("%06d", mustRandInt(0, 999999))
	hash := store.SetupCodeHasher(raw)

	if err := db.CreateSetupCode(ctx, tenant.ID, hash, time.Now()); err != nil {
		return fmt.Errorf("setup-admin: %w", err)
	}

	fmt.Printf("Setup code for admin user: %s\n", raw)
	fmt.Println("This code expires in 15 minutes and can only be used once.")
	return nil
}

// runResetAdmin resets the password of an admin user in a single-tenant
// deployment. The new password is a one-time code printed to stdout.
func runResetAdmin(ctx context.Context, cfg config, log *slog.Logger) error {
	if cfg.tenancy != "single" {
		return errors.New("-reset-admin requires -tenancy single (private on-prem only)")
	}
	email := cfg.setupAdminEmail
	if email == "" {
		return errors.New("-reset-admin requires -setup-admin-email (or DLP_SETUP_ADMIN_EMAIL)")
	}

	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("reset-admin: open database: %w", err)
	}
	defer db.Close()

	tenant, err := db.SoleTenant(ctx)
	if err != nil {
		return fmt.Errorf("reset-admin: %w", err)
	}

	user, err := db.FindAdminByEmail(ctx, tenant.ID, email)
	if err != nil {
		return fmt.Errorf("reset-admin: %w", err)
	}

	// Generate a 6-digit one-time code.
	raw := fmt.Sprintf("%06d", mustRandInt(0, 999999))
	hash, err := auth.NewPasswordHasher().Hash(raw)
	if err != nil {
		return fmt.Errorf("reset-admin: hash: %w", err)
	}

	if err := db.UpdatePasswordHash(ctx, tenant.ID, user.ID, hash); err != nil {
		return fmt.Errorf("reset-admin: %w", err)
	}
	if _, err := db.AppendAudit(ctx, store.AuditEntry{
		TenantID:   tenant.ID,
		ActorID:    &user.ID,
		ActorEmail: user.Email,
		Action:     "user.admin_password_reset",
		TargetType: "user",
		TargetID:   user.ID.String(),
	}); err != nil {
		return fmt.Errorf("reset-admin: audit: %w", err)
	}

	fmt.Printf("Admin password reset code for %s: %s\n", email, raw)
	fmt.Println("This code is valid for a single sign-in.")
	return nil
}

// mustRandInt returns a random int in [min, max]. Panics on failure; this is
// only used in CLI subcommands where a failure means the binary cannot do
// its one job. The bounds are inclusive so a 6-digit code can be 000000
// through 999999, and the draw comes from crypto/rand.
func mustRandInt(min, max int) int {
	if max < min {
		panic("mustRandInt: max < min")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		panic(err)
	}
	return min + int(n.Int64())
}
