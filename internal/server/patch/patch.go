package patch

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/repo"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Sentinels mirror the SQLite domain's error vocabulary so callers can
// errors.Is() the same way the HTTP layer did. They are re-homed here rather
// than taken from the host store, whose only exported sentinel is ErrNoTenant.
var (
	ErrNotFound  = errors.New("patch: not found")
	ErrConflict  = errors.New("patch: conflict")
	ErrInvalid   = errors.New("patch: invalid")
	ErrForbidden = errors.New("patch: forbidden")
	// ErrUnavailable: an outside source (CISA) could not be reached.
	ErrUnavailable = errors.New("patch: unavailable")
)

// errf wraps a sentinel with detail so callers can errors.Is() it.
func errf(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

// Policy holds the organisation rules the service enforces: the two-person
// rules for packages and deployments, and separation of duties. Ported from
// the subset of store.Policy that survives into this phase; MFA, setup codes,
// network limits and acquisition stale-after are deferred to later phases.
type Policy struct {
	// ApprovalsRequired by package severity (default 1). critical: 2 means two
	// distinct approvers must approve before publication.
	ApprovalsRequired map[string]int
	// SeparationOfDuties: whoever approved a package may not deploy it.
	SeparationOfDuties bool
	// Deadlines from vendor release to required install, by severity.
	Deadlines map[string]time.Duration
	// DeploymentApprovals: distinct approvers (not the creator) a deployment
	// needs before it activates. 0 means DefaultDeploymentApprovals.
	DeploymentApprovals int
}

// DefaultDeploymentApprovals is the approval count when none is configured:
// the creator plus one other person, i.e. the two-person rule.
const DefaultDeploymentApprovals = 1

// RequiredDeploymentApprovals is the configured deployment-approval count.
func (p Policy) RequiredDeploymentApprovals() int {
	if p.DeploymentApprovals > 0 {
		return p.DeploymentApprovals
	}
	return DefaultDeploymentApprovals
}

// required is how many approvers a package of this severity needs (>= 1).
func (p Policy) required(severity string) int {
	if n := p.ApprovalsRequired[severity]; n > 1 {
		return n
	}
	return 1
}

// Service is the Postgres-backed patch control plane. It is the host-service
// analogue of the SQLite *store.Store: stateless across replicas, every
// mutation scoped to a tenant through db.InTenant and audited in the same
// transaction through db.AppendAuditTx.
type Service struct {
	db *store.DB
	// objects holds approved package content, one tenant-confined repo.Repo per
	// call (repoFor). Nil means content publish/download is not configured.
	objects objstore.Store
	sealer  pki.Sealer
	signer  *pki.SigningKey
	// signerMu guards signer, which RotateSigningKey swaps. Read it through
	// activeSigner.
	signerMu     sync.RWMutex
	now          func() time.Time
	policy       Policy
	downloadMode string
	presignTTL   time.Duration
	notify       func(tenant, device uuid.UUID)
	// Intake (intakefile.go): local scratch directory, upload cap and the
	// vendor-signature checker.
	quarantineDir   string
	maxBundleBytes  int64
	vendor          VendorChecker
	vendorRootsFile string
	// onHalt announces an automatic halt (fleetrings.go); nil means nobody.
	onHalt func(ctx context.Context, tenantID uuid.UUID, title, body, link string)
	// onLost announces a lost-after-install (sweep.go); nil means nobody.
	onLost func(ctx context.Context, tenantID uuid.UUID, endpointID, depID, detail string)
	// onAlert emits typed patch alerts (G-70); nil means nobody.
	onAlert func(ctx context.Context, tenantID uuid.UUID, kind, title, body, link string)
	// onEvent hands structured events to the automation workflow engine
	// (PRD 18): today, a device's install failing for good. Nil drops them.
	onEvent func(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any)
	// detect is the optional detection hook (hooks.go); nil means inventory
	// alone decides whether a patch is present.
	detect DetectHook
	// scanner is the optional external virus/malware scanner (watcher.go).
	scanner ScannerHook
	// rateLimiter is the optional intake rate limiter (watcher.go).
	rateLimiter RateLimiter
	// homeRegion is the deployment's -region label. A tenant data_residency
	// pin that differs from it (or a pin when home is empty) refuses object
	// writes (F1). Empty home with empty pins keeps prior single-region behaviour.
	homeRegion string
}

// Download modes for Options.DownloadMode.
const (
	// DownloadAuto presigns when the backend can and streams through the mTLS
	// content endpoint when it cannot (filesystem).
	DownloadAuto = "auto"
	// DownloadPresigned requires a presigned URL; an fs backend is an error,
	// never a silent stream (SaaS must not proxy package bytes).
	DownloadPresigned = "presigned"
	// DownloadStream always streams through the API.
	DownloadStream = "stream"
)

const (
	// DefaultPresignTTL is the lifetime of a presigned download URL. A
	// presigned URL is a bearer capability for this long; see ADR-0015.
	DefaultPresignTTL = 5 * time.Minute
	// MaxPresignTTL caps Options.PresignTTL.
	MaxPresignTTL = 15 * time.Minute
)

// ErrObjectsNotConfigured is returned when package content is requested but the
// service has no object store.
var ErrObjectsNotConfigured = errors.New("patch: object store not configured")

// Options configure New. The zero value is valid: Policy defaults are filled
// the way internal/patch/server.New defaulted store.Policy.
type Options struct {
	Policy Policy
	// Now overrides the clock (tests). Defaults to time.Now.
	Now func() time.Time
	// Objects is the object store for package content. New's objects argument
	// wins when both are set.
	Objects objstore.Store
	// DownloadMode is auto (default), presigned or stream.
	DownloadMode string
	// PresignTTL is the presigned URL lifetime: default 5m, capped at 15m.
	PresignTTL time.Duration
	// Notify wakes a device's command long-poll after a target is dispatched.
	// Nil means no wake-up (wired in a later step).
	Notify func(tenant, device uuid.UUID)
	// QuarantineDir is the local scratch directory intake extracts uploaded
	// bundles into. It is never served. Default
	// <os.TempDir>/dssone-patch-quarantine.
	QuarantineDir string
	// MaxBundleBytes caps one uploaded bundle; default DefaultMaxBundleBytes.
	MaxBundleBytes int64
	// VendorRoots are the code-signing roots for the intake vendor-signature
	// check; nil means the host's system roots.
	VendorRoots *x509.CertPool
	// RequireVendorSignature rejects a bundle with an invalid or unsigned
	// payload at intake (unverified formats still pass).
	RequireVendorSignature bool
	// VendorRootsFile is the PEM the operator pinned. The automation pass
	// reads it to warn before a certificate in it expires. Empty means
	// the host system roots, which are not alerted on.
	VendorRootsFile string
	// HomeRegion is the deployment's -region label. A tenant pin that names
	// another region is refused on every object write (F1).
	HomeRegion string
}

// DefaultMaxBundleBytes caps an uploaded bundle when Options.MaxBundleBytes is
// unset: 2 GiB.
const DefaultMaxBundleBytes int64 = 2 << 30

// DefaultQuarantineDir is the intake scratch directory when none is set.
func DefaultQuarantineDir() string { return filepath.Join(os.TempDir(), "dssone-patch-quarantine") }

// New builds the service, loading or creating the deployment-wide
// bundle-signing key against patch_signing_key (sealed under the KEK). Modelled
// on the host services' New (e.g. internal/server/rollout): dependencies in,
// options applied, invariants established before the first request.
func New(db *store.DB, objects objstore.Store, sealer pki.Sealer, opts Options) (*Service, error) {
	if db == nil {
		return nil, errors.New("patch: nil store")
	}
	if objects == nil {
		objects = opts.Objects
	}
	mode := opts.DownloadMode
	if mode == "" {
		mode = DownloadAuto
	}
	switch mode {
	case DownloadAuto, DownloadPresigned, DownloadStream:
	default:
		return nil, fmt.Errorf("patch: unknown download mode %q (valid: auto, presigned, stream)", mode)
	}
	ttl := opts.PresignTTL
	if ttl <= 0 {
		ttl = DefaultPresignTTL
	}
	if ttl > MaxPresignTTL {
		ttl = MaxPresignTTL
	}
	s := &Service{
		db:           db,
		objects:      objects,
		sealer:       sealer,
		now:          opts.Now,
		policy:       opts.Policy,
		downloadMode: mode,
		presignTTL:   ttl,
		notify:       opts.Notify,

		quarantineDir:   opts.QuarantineDir,
		maxBundleBytes:  opts.MaxBundleBytes,
		vendorRootsFile: opts.VendorRootsFile,
		homeRegion:      strings.TrimSpace(opts.HomeRegion),
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.quarantineDir == "" {
		s.quarantineDir = DefaultQuarantineDir()
	}
	if s.maxBundleBytes <= 0 {
		s.maxBundleBytes = DefaultMaxBundleBytes
	}
	// P11: CRL checking on at intake by default; a revoked vendor certificate
	// must not pass because CheckRevocation was left false forever.
	s.vendor = VendorChecker{
		Roots: opts.VendorRoots, RequireValid: opts.RequireVendorSignature,
		CheckRevocation: true, Now: s.now,
	}
	if s.policy.DeploymentApprovals == 0 {
		s.policy.DeploymentApprovals = DefaultDeploymentApprovals
	}
	if sealer != nil {
		signer, err := s.loadOrCreateSigningKey(context.Background())
		if err != nil {
			return nil, fmt.Errorf("patch: bundle signing key: %w", err)
		}
		s.signer = signer
	}
	return s, nil
}

// repoFor returns the tenant-confined content repository, or nil when no object
// store is configured. Every content access goes through it, so a tenant's
// objects are only reachable under tenants/<tenant>/patch/.
//
// A non-empty data_residency pin that this deployment does not serve returns
// nil (same as unconfigured): callers already treat nil as "cannot write".
// Prefer repoForChecked when the caller can surface ErrUnknownRegion.
func (s *Service) repoFor(tenant uuid.UUID) *repo.Repo {
	rp, err := s.repoForChecked(context.Background(), tenant)
	if err != nil {
		return nil
	}
	return rp
}

// repoForChecked is repoFor with an explicit residency error.
func (s *Service) repoForChecked(ctx context.Context, tenant uuid.UUID) (*repo.Repo, error) {
	if s.objects == nil {
		return nil, nil
	}
	if err := s.enforceResidency(ctx, tenant); err != nil {
		return nil, err
	}
	return repo.ForTenant(s.objects, tenant), nil
}

// enforceResidency refuses object I/O when the tenant's pin names a region
// this deployment does not serve (F1). Empty pin → home (allowed). Pin equals
// home → allowed. Pin set with no home label, or pin ≠ home → ErrUnknownRegion.
func (s *Service) enforceResidency(ctx context.Context, tenant uuid.UUID) error {
	pin, err := s.db.DataResidency(ctx, tenant)
	if err != nil {
		return err
	}
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return nil
	}
	if s.homeRegion == "" {
		return fmt.Errorf("%w: tenant pin %q set but this deployment has no home region (-region)", objstore.ErrUnknownRegion, pin)
	}
	if pin != s.homeRegion {
		return fmt.Errorf("%w: tenant pin %q is not served (home is %q)", objstore.ErrUnknownRegion, pin, s.homeRegion)
	}
	return nil
}

// PublishFunc returns the publish callback SetPackageState takes: it copies the
// package's quarantined payload into the tenant's repository, re-verifying the
// SHA-256 of the stored object. The payload is a quarantine object on the same
// tenant-confined store (uploads through IntakeFile, so any replica can
// approve) or, for older rows, a local file.
func (s *Service) PublishFunc(tenant uuid.UUID) func(Package) error {
	return func(p Package) error {
		if p.Kind == manifest.KindNative {
			// Nothing to publish: the endpoint installs from the OS's own
			// source (vendor-first); this deployment holds no payload.
			return nil
		}
		rp, err := s.repoForChecked(context.Background(), tenant)
		if err != nil {
			return err
		}
		if rp == nil {
			return ErrObjectsNotConfigured
		}
		if repo.IsQuarantineKey(p.QuarantinePath) {
			return rp.PublishQuarantined(context.Background(), p.QuarantinePath, p.SHA256, p.Size, filepath.Join(s.quarantineDir, "publish"))
		}
		return rp.Publish(context.Background(), p.QuarantinePath, p.SHA256, p.Size)
	}
}

// MaxBundleBytes is the upload cap for one bundle.
func (s *Service) MaxBundleBytes() int64 { return s.maxBundleBytes }

// QuarantineDir is the local intake scratch directory (never served).
func (s *Service) QuarantineDir() string { return s.quarantineDir }

// dropQuarantined deletes a package's quarantine object once it is no longer
// needed (approved and published, or purged). Local paths are left to the
// caller. A failure only leaves an orphan object, so it is logged.
func (s *Service) dropQuarantined(ctx context.Context, tenant uuid.UUID, ref string) error {
	if !repo.IsQuarantineKey(ref) {
		return nil
	}
	rp, err := s.repoForChecked(ctx, tenant)
	if err != nil {
		return err
	}
	if rp == nil {
		return ErrObjectsNotConfigured
	}
	return rp.QuarantineDelete(ctx, ref)
}

// SetPolicy replaces the policy (used by the server on config reload).
func (s *Service) SetPolicy(p Policy) {
	if p.DeploymentApprovals == 0 {
		p.DeploymentApprovals = DefaultDeploymentApprovals
	}
	s.policy = p
}

// nowStr is the RFC 3339 string the SQLite schema used for its text
// timestamp columns, which the ported text columns in the patch_* tables keep.
func (s *Service) nowStr() string { return s.now().UTC().Format(time.RFC3339Nano) }

// --- audit fold -----------------------------------------------------------

// ev is what a ported method supplies; audit maps it onto the host's
// store.AuditEntry and writes it on the host's single per-tenant hash chain.
type ev struct {
	Actor      string         // "user:alice@acme" or "system:intake"
	Action     string         // e.g. "package.approved"
	ObjectType string         // -> AuditEntry.TargetType
	ObjectID   string         // -> AuditEntry.TargetID
	Failure    bool           // -> Detail.outcome = "failure"
	PackageID  string         // -> Detail.package_id
	Details    map[string]any // -> Detail (merged)
}

// audit folds one patch-domain event onto the host audit_log inside the caller's
// transaction, so the state change and its audit row commit together (or roll
// back together). It never opens a second chain.
//
// # Field mapping (SQLite store.Ev -> host store.AuditEntry)
//
//	Ev.Actor "user:<email>"  -> AuditEntry.ActorEmail (the "user:" prefix is
//	                            stripped; a "system:*" actor leaves ActorEmail
//	                            empty and is recorded under detail.actor).
//	Ev.Action                -> AuditEntry.Action
//	Ev.ObjectType            -> AuditEntry.TargetType
//	Ev.ObjectID              -> AuditEntry.TargetID
//	Ev.PackageID             -> detail.package_id (when non-empty)
//	Ev.Failure               -> detail.outcome = "failure" (else "success")
//	Ev.Details               -> detail.* (merged; the offpatch "alert" signal is
//	                            folded in here, there being no alerts table).
//
// ActorID is left nil: the patch domain identifies actors by email/subject,
// and resolving a host users row for every event is deferred. The email still
// records who acted, which is what ListAuditEntries filters on.
func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, e ev) error {
	detail := map[string]any{}
	for k, v := range e.Details {
		detail[k] = v
	}
	if e.PackageID != "" {
		detail["package_id"] = e.PackageID
	}
	if e.Failure {
		detail["outcome"] = "failure"
	} else {
		detail["outcome"] = "success"
	}

	email := ""
	if rest, ok := strings.CutPrefix(e.Actor, "user:"); ok {
		email = rest
	} else if e.Actor != "" {
		// A machine actor ("system:intake"): no email, but keep who acted.
		detail["actor"] = e.Actor
	}

	raw, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("patch: marshal audit detail: %w", err)
	}

	_, err = s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
		TenantID:   tenantID,
		OccurredAt: s.now(),
		ActorEmail: email,
		Action:     e.Action,
		TargetType: e.ObjectType,
		TargetID:   e.ObjectID,
		Detail:     raw,
	})
	return err
}

// requireReason refuses an empty reason, as the SQLite domain did.
func requireReason(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errf(ErrInvalid, "a reason is required")
	}
	return nil
}

// newBusinessID returns a short business key with a prefix ("d-", "w-"), the
// way store.NewID did for deployments. The uuid surrogate is store.NewID().
func newBusinessID(prefix string) string {
	return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

// noRows reports whether err is pgx's no-row sentinel.
func noRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
