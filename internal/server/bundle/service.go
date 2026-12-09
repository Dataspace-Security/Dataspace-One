package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxBundleBytes caps a compiled bundle. Bundles go to every endpoint on every
// change, so a tenant that writes ten thousand policies should get a clear error
// at publish time rather than a fleet-wide bandwidth incident.
const MaxBundleBytes = 5 << 20

var (
	ErrNoBundle       = errors.New("bundle: no bundle has been published")
	ErrBundleTooLarge = errors.New("bundle: compiled bundle exceeds the size limit")
)

type Clock func() time.Time

type Service struct {
	db       *store.DB
	sealer   pki.Sealer
	now      Clock
	notifier *Notifier
	// datasets is nil when exact data matching is not configured, in which
	// case bundles carry no indexes and any policy naming one simply never
	// matches.
	datasets DatasetSource
	// onDatasetDropped fires when a publish ships policies that name a
	// dataset the catalog does not have. Nil stays quiet.
	onDatasetDropped func(context.Context, uuid.UUID, []string)
	// fingerprints is nil when no document fingerprints are configured, in
	// which case bundles carry none -- the same "costs nothing unused"
	// shape as datasets.
	fingerprints FingerprintSource
	// content is the vendor-signed detector content pack, already verified at
	// startup and carried into every bundle unchanged. Empty means the built-in
	// detector set, which is what every deployment ran before packs existed.
	content string
	// licenceGrants is the on-prem entitlement authority: per product, the set
	// of paid features the signed licence grant unlocks. Nil in SaaS, where the
	// authority is the live tenant_entitlements table (featuresFor reads it per
	// tenant). Set by main.go under -tenancy single via WithLicenceGrant, the
	// twin of the api layer's entsource.go entitlementView: on-prem the empty
	// tenant_entitlements table must never be read as "no paid feature", so the
	// grant is consulted instead. A product absent from the map (e.g. patcher
	// under a dslic1-derived grant) resolves to defaults only.
	licenceGrants map[string][]string
	// noticeBase is the public origin the employee notice is served from
	// (SetNoticeBase); empty means bundles carry no notice link.
	noticeBase string
}

// WithLicenceGrant attaches the on-prem entitlement authority: a per-product
// map of the paid features the signed licence grant unlocks (product key ->
// allowed feature strings). Once set, featuresFor builds each product's
// entitlement view from this grant instead of the tenant_entitlements table,
// which is empty on a fresh on-prem install. Left unset in SaaS. Mirrors the
// WithContent/WithDatasets/WithFingerprints wiring; main.go calls it only under
// -tenancy single when a grant is available.
func (s *Service) WithLicenceGrant(grants map[string][]string) *Service {
	s.licenceGrants = grants
	return s
}

// WithContent attaches the signed detector content pack carried to endpoints.
func (s *Service) WithContent(token string) *Service {
	s.content = token
	return s
}

// ContentToken is the signed content pack this service puts in every
// bundle, "" for the built-in detector set, for the server-side sample
// tester to build the detector set the endpoints build from it.
func (s *Service) ContentToken() string {
	if s == nil {
		return ""
	}
	return s.content
}

// WithDatasets attaches the exact-match index source.
func (s *Service) WithDatasets(d DatasetSource) *Service {
	s.datasets = d
	return s
}

// WithFingerprints attaches the document fingerprint source.
func (s *Service) WithFingerprints(f FingerprintSource) *Service {
	s.fingerprints = f
	return s
}

func New(db *store.DB, sealer pki.Sealer, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, sealer: sealer, now: now, notifier: NewNotifier()}
}

func (s *Service) Notifier() *Notifier { return s.notifier }

// SetDatasetDroppedAlert is called when a publish names a dataset that is
// not in the catalog.
func (s *Service) SetDatasetDroppedAlert(fn func(context.Context, uuid.UUID, []string)) {
	if s != nil {
		s.onDatasetDropped = fn
	}
}

// failClosedBlocking is the workspace choice for blocking policies. No
// saved row means off. ADR-0004: fail closed is never the default. Monitor
// mode, a device with no bundle, and the kernel's own timeout stay unchanged.
func (s *Service) failClosedBlocking(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var on bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select coalesce((select fail_closed_blocking from server_settings), false)`).Scan(&on)
		return err
	})
	if err != nil {
		return false, err
	}
	return on, nil
}

// applyFailClosed marks every blocking policy fail-closed when the workspace
// has opted in. Draft and publish both call it, so the digest a second person
// approves is the digest that ships.
func applyFailClosed(policies []policy.Policy, on bool) {
	if !on {
		return
	}
	for i := range policies {
		if policies[i].Action.Verdict.Blocks() {
			policies[i].Action.FailClosed = true
		}
	}
}

// EnsureSigningKey returns the tenant's active bundle signing key, generating
// one on first use.
func (s *Service) EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error) {
	record, err := s.db.ActiveSigningKey(ctx, tenantID)
	if err == nil {
		return record, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return store.SigningKeyRecord{}, fmt.Errorf("bundle: read signing key: %w", err)
	}

	key, err := pki.NewSigningKey()
	if err != nil {
		return store.SigningKeyRecord{}, err
	}
	public, sealed, err := key.Seal(ctx, s.sealer)
	if err != nil {
		return store.SigningKeyRecord{}, err
	}

	record, err = s.db.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenantID, PublicKey: public, PrivateKey: sealed,
	})
	if err != nil {
		// A concurrent publish may have won the partial unique index.
		if existing, readErr := s.db.ActiveSigningKey(ctx, tenantID); readErr == nil {
			return existing, nil
		}
		return store.SigningKeyRecord{}, err
	}
	return record, nil
}

// PublicKey returns the key an agent pins at enrollment.
func (s *Service) PublicKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	record, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return record.PublicKey, nil
}

// Publish compiles the tenant's enabled policies into a bundle for one device
// group, signs it, and stores it. It is PublishWithNote with no note.
func (s *Service) Publish(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID,
	author *uuid.UUID) (store.Bundle, error) {
	return s.PublishWithNote(ctx, tenantID, groupID, author, "")
}

// compiledPolicies reads the enabled policies at their current versions in
// the form a bundle carries them.
//
// Compilation reads each policy at its current published version and embeds
// that version number. An incident can then cite exactly what was in force,
// and a policy edited after a bundle was cut does not retroactively change what
// the fleet was enforcing.
//
// A device-control rule whose expires_at has passed by the server's clock is
// left out. The endpoint stops applying it at that moment anyway, but by its
// own clock, and a device whose clock has been set back would otherwise keep
// an expired allow alive for as long as it held a bundle carrying it.
func (s *Service) compiledPolicies(ctx context.Context, tenantID uuid.UUID) ([]policy.Policy, error) {
	policies, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: read policies: %w", err)
	}

	now := s.now()
	compiled := make([]policy.Policy, 0, len(policies))
	deviceRules := map[string]policy.DeviceRule{}
	for _, p := range policies {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return nil, fmt.Errorf("bundle: policy %s version %d is not decodable: %w",
				p.ID, p.Version, err)
		}
		if doc.DeviceControl != nil {
			if exp := doc.DeviceControl.ExpiresAt; exp != nil && !now.Before(*exp) {
				slog.Debug("bundle: leaving out an expired device rule", "tenant", tenantID,
					"policy", p.ID, "name", p.Name, "expired_at", exp.UTC())
				continue
			}
			deviceRules[p.ID.String()] = *doc.DeviceControl
		}
		compiled = append(compiled, policy.ApplyStage(policy.Policy{
			ID:         p.ID.String(),
			Version:    p.Version,
			Name:       p.Name,
			Enabled:    true,
			Severity:   p.Severity,
			Order:      p.Order,
			Match:      doc.Match,
			Action:     doc.Action,
			Exceptions: doc.Exceptions,
			// Scheduled activation (PRD 3.1), honoured on the endpoint.
			ActiveFrom:  doc.ActiveFrom,
			ActiveUntil: doc.ActiveUntil,
		}, policy.Stage(p.Stage)))
	}
	// Device-control rules: the first that matches a device decides
	// (internal/policy/devicecontrol.go), then device groups become ids.
	policy.ApplyDeviceControlOrder(compiled, deviceRules)
	if err := ExpandDeviceGroups(ctx, s.db, tenantID, compiled); err != nil {
		return nil, err
	}
	if err := ExpandDirectoryGroups(ctx, s.db, tenantID, compiled); err != nil {
		return nil, err
	}
	return compiled, nil
}

// ExpandDeviceGroups replaces every device-group reference in the compiled
// policies with the group's current members, so the endpoint matches device
// ids it knows. Membership is read at compile time: a device that joins a
// group is covered by the group's rules from the next publish. Shared with
// the simulator, which must expand exactly as a publish does.
func ExpandDeviceGroups(ctx context.Context, db *store.DB, tenantID uuid.UUID, compiled []policy.Policy) error {
	var refs []string
	for _, p := range compiled {
		refs = append(refs, policy.ReferencedDeviceGroups(p)...)
	}
	if len(refs) == 0 {
		return nil
	}
	members, err := db.DeviceGroupMembers(ctx, tenantID, refs)
	if err != nil {
		return fmt.Errorf("bundle: device groups: %w", err)
	}
	for i := range compiled {
		policy.ExpandDeviceGroups(&compiled[i], members)
	}
	return nil
}

// ExpandDirectoryGroups replaces every directory-group reference in the
// compiled policies' subjects with the group's current members' email
// addresses (policy.ExpandDirectoryGroups, gap GA23), so the endpoint matches
// the user it reports. Membership is read at compile time. Shared with the
// simulator, which must expand exactly as a publish does.
func ExpandDirectoryGroups(ctx context.Context, db *store.DB, tenantID uuid.UUID, compiled []policy.Policy) error {
	var refs []string
	for _, p := range compiled {
		refs = append(refs, policy.ReferencedDirectoryGroups(p)...)
		// owner.groups names the owning department the same way (PRD 3.2).
		refs = append(refs, policy.ReferencedOwnerGroups(p)...)
	}
	if len(refs) == 0 {
		return nil
	}
	members, err := db.DirectoryGroupMembers(ctx, tenantID, refs)
	if err != nil {
		return fmt.Errorf("bundle: directory groups: %w", err)
	}
	for i := range compiled {
		policy.ExpandDirectoryGroups(&compiled[i], members)
		policy.ExpandOwnerGroups(&compiled[i], members)
	}
	return nil
}

// PublishWithNote compiles the tenant's enabled policies and every
// classifier into a bundle for one device group, signs it, records its
// manifest and the publisher's note beside it, and starts its rollout.
func (s *Service) PublishWithNote(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID,
	author *uuid.UUID, note string) (store.Bundle, error) {
	return s.PublishWith(ctx, tenantID, groupID, author, note, store.RolloutOptions{AutoPromote: true})
}

// PublishWith is PublishWithNote with how the rollout moves: its speed,
// soak and whether it widens on its own (rollout.RolloutOptionsFor).
func (s *Service) PublishWith(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID,
	author *uuid.UUID, note string, roll store.RolloutOptions) (store.Bundle, error) {

	compiled, err := s.compiledPolicies(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	if on, err := s.failClosedBlocking(ctx, tenantID); err != nil {
		return store.Bundle{}, err
	} else {
		applyFailClosed(compiled, on)
	}

	// Indexes are loaded before signing so the bundle a device verifies is the
	// bundle it can evaluate: a policy naming a dataset whose index arrived on
	// its own timeline would silently match nothing until it turned up.
	indexes, err := s.datasetsFor(ctx, tenantID, compiled)
	if err != nil {
		return store.Bundle{}, err
	}
	// Destination groups the same way: a policy written against a group
	// expands to the group's concrete selectors here, so the rule that ships
	// is the rule the endpoint can match, and the group travels in the map
	// for the manifest and the URL tester. This mutates compiled in place,
	// before it is signed.
	groups, err := s.groupsFor(ctx, tenantID, compiled)
	if err != nil {
		return store.Bundle{}, err
	}
	fingerprints, err := s.fingerprintsFor(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	labels, err := s.labelsFor(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	vendorLabels, err := s.vendorLabelsFor(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	// The tenant's own detectors travel with the policies that name them.
	customs, err := s.db.ListCustomDetectors(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: custom detectors: %w", err)
	}
	specs := make([]detection.PatternSpec, 0, len(customs))
	for _, c := range customs {
		specs = append(specs, c.Spec())
	}
	// The built-ins the tenant switched off travel the same way, and each is
	// a manifest entry, so the publish names it (manifest.go).
	off, err := s.db.DisabledDetectorIDs(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: disabled detectors: %w", err)
	}
	exclusions, err := s.db.DiscoveryExclusions(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: discovery exclusions: %w", err)
	}
	transcripts, err := s.db.AITranscript(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: ai transcript: %w", err)
	}
	mcpNames, err := s.db.MCPProcesses(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: mcp processes: %w", err)
	}

	return s.signAndRoll(ctx, tenantID, groupID, author, policy.Bundle{
		Policies:       compiled,
		DefaultVerdict: policy.Log,
		// Fail open unless the tenant has explicitly chosen otherwise;
		// see docs/adr/0004-agent-safety.md.
		FailOpen:            true,
		Datasets:            indexes,
		Fingerprints:        fingerprints,
		Labels:              labels,
		VendorLabels:        vendorLabels,
		CustomDetectors:     specs,
		DestinationGroups:   groups,
		DisabledDetectors:   off,
		DiscoveryExclusions: exclusions,
		AITranscript:        transcripts,
		MCPProcesses:        mcpNames,
	}, store.BundleMeta{Note: note, HonoursCreateIncident: true}, roll)
}

// Restore republishes the content of an earlier bundle as a new version in
// the same scope, and starts its rollout. The restored bundle carries the
// source's HonoursCreateIncident marker along with its policies.
//
// Never the old version number: every agent refuses a bundle that is not
// newer than the one it holds -- the anti-rollback check that stops a stale
// bundle being replayed at a fleet -- so going back means going forward with
// old content. The policies, their rules and versions, the custom detectors,
// fingerprints, datasets, labels and switched-off built-in detectors are
// exactly the old bundle's. Two things
// are not, on purpose: the vendor's detector content pack and the group's
// feature entitlements are today's, because neither is something the tenant
// authored or something a restore should be able to wind back.
//
// The policy table is not touched. Edits made since stay where they are and
// show as unpublished changes against the restored bundle.
//
// rolledBack, when set, is the rollout this restore replaces: it is closed as
// rolled_back in the same transaction the new rollout starts in.
func (s *Service) Restore(ctx context.Context, tenantID uuid.UUID, version int64,
	author *uuid.UUID, note string, rolledBack *uuid.UUID) (restored, source store.Bundle, err error) {

	source, err = s.db.BundleByVersion(ctx, tenantID, version)
	if err != nil {
		return store.Bundle{}, store.Bundle{}, err
	}
	var old policy.Bundle
	if err := json.Unmarshal(source.Payload, &old); err != nil {
		return store.Bundle{}, source, fmt.Errorf("bundle: v%d does not decode: %w", version, err)
	}

	from := source.Version
	transcripts, err := s.db.AITranscript(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, source, fmt.Errorf("bundle: ai transcript: %w", err)
	}
	mcpNames, err := s.db.MCPProcesses(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, source, fmt.Errorf("bundle: mcp processes: %w", err)
	}
	restored, err = s.signAndRoll(ctx, tenantID, source.DeviceGroupID, author, policy.Bundle{
		Policies:            old.Policies,
		DefaultVerdict:      old.DefaultVerdict,
		FailOpen:            old.FailOpen,
		Datasets:            old.Datasets,
		Fingerprints:        old.Fingerprints,
		Labels:              old.Labels,
		VendorLabels:        old.VendorLabels,
		CustomDetectors:     old.CustomDetectors,
		DestinationGroups:   old.DestinationGroups,
		DisabledDetectors:   old.DisabledDetectors,
		DiscoveryExclusions: old.DiscoveryExclusions,
		AITranscript:        transcripts,
		MCPProcesses:        mcpNames,
	}, store.BundleMeta{Note: note, RestoredFrom: &from,
		// The policies are the source's, compiled from whatever their
		// create_incident said then; restoring a bundle published before
		// migration 0124 must not start honouring values that never decided
		// anything.
		HonoursCreateIncident: source.HonoursCreateIncident},
		store.RolloutOptions{AutoPromote: true, RolledBack: rolledBack})
	return restored, source, err
}

// SignPayload signs bytes with the tenant's bundle signing key, the key the
// agent already pins. The caller signs the exact bytes it stores.
func (s *Service) SignPayload(ctx context.Context, tenantID uuid.UUID, payload []byte) ([]byte, error) {
	key, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	signer, err := pki.LoadSigningKey(ctx, key.PublicKey, key.PrivateKey, s.sealer)
	if err != nil {
		return nil, err
	}
	return signer.Sign(payload), nil
}

// DecodePolicies reads the compiled policies out of a stored bundle's
// payload, for a check that has to look at what a restore would ship.
func DecodePolicies(b store.Bundle) ([]policy.Policy, error) {
	var decoded policy.Bundle
	if err := json.Unmarshal(b.Payload, &decoded); err != nil {
		return nil, err
	}
	return decoded.Policies, nil
}

// signAndRoll finishes a bundle whose tenant content is already decided:
// it adds the content pack and the group's features, signs it under a newly
// allocated version, records its manifest, and starts its rollout.
func (s *Service) signAndRoll(ctx context.Context, tenantID uuid.UUID, groupID, author *uuid.UUID,
	b policy.Bundle, meta store.BundleMeta, roll store.RolloutOptions) (store.Bundle, error) {

	key, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	signer, err := pki.LoadSigningKey(ctx, key.PublicKey, key.PrivateKey, s.sealer)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: load signing key: %w", err)
	}

	// The group's effective feature set rides inside the same signed payload,
	// resolved before signing for the same reason the indexes are: a device
	// that verifies the bundle holds its entitlements too (see features.go).
	features, err := s.featuresFor(ctx, tenantID, groupID)
	if err != nil {
		return store.Bundle{}, err
	}
	b.TenantID = tenantID.String()
	b.DeviceGroupID = ""
	if groupID != nil {
		b.DeviceGroupID = groupID.String()
	}
	b.Content = s.content
	b.Features = features
	// Like the features, the overrides are today's, whatever the content:
	// a publish or a restore must not drop a watch or a block in force.
	if b.Overrides, err = s.overridesFor(ctx, tenantID, groupID); err != nil {
		return store.Bundle{}, err
	}
	if b.CorporateDomains, err = s.corporateDomainsFor(ctx, tenantID); err != nil {
		return store.Bundle{}, err
	}
	// The NetBIOS -> verified domain mapping that ties CORP\jdoe to
	// jdoe@corp.example (policy.IdentityMatches): today's, like the
	// corporate domains, so a restore cannot bring back a mapping an
	// administrator removed.
	if b.IdentityDomains, err = s.db.IdentityDomains(ctx, tenantID); err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: identity domains: %w", err)
	}
	if b.Coaching, err = s.coachingFor(ctx, tenantID); err != nil {
		return store.Bundle{}, err
	}
	if b.NoticeURL, err = s.noticeURLFor(ctx, tenantID); err != nil {
		return store.Bundle{}, err
	}
	// What the agents must not watch (PRD 38): today's, like the notice, so
	// neither a publish of old content nor a restore can bring back
	// monitoring the workspace has promised its people it stopped.
	scope, err := s.db.MonitoringExclusions(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: monitoring exclusions: %w", err)
	}
	b.MonitoringExclusions = nil
	if !scope.Empty() {
		b.MonitoringExclusions = &scope
	}
	// Business hours, the corporate network and the classification rules
	// (PRD 3.2, 1.4): today's, like the corporate domains (context.go).
	if err = s.contextFor(ctx, tenantID, &b); err != nil {
		return store.Bundle{}, err
	}
	// The workspace's own name and colour on its people's prompts (PRD 15):
	// today's, like the notice.
	brand, err := s.db.BrandingOf(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: branding: %w", err)
	}
	b.Branding = nil
	if brand.ProductName != "" || brand.PrimaryColor != "" {
		b.Branding = &policy.Branding{ProductName: brand.ProductName, Color: brand.PrimaryColor}
	}

	manifestDoc := ManifestOf(b)
	if missing := droppedDatasetNames(b.Policies, b.Datasets); len(missing) > 0 {
		for _, name := range missing {
			manifestDoc.Classifiers = append(manifestDoc.Classifiers, ManifestClassifier{
				Kind: KindDatasetDropped, Name: name, Hash: digest("dropped:" + name),
				Summary: "named by a policy and missing from the catalog; that condition cannot match",
			})
		}
		if s.onDatasetDropped != nil {
			s.onDatasetDropped(ctx, tenantID, missing)
		}
	}
	manifest, err := json.Marshal(manifestDoc)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: manifest: %w", err)
	}
	meta.Manifest = manifest

	record, err := s.insertSigned(ctx, tenantID, groupID, author, b, meta, key.ID, signer)
	if err != nil {
		return store.Bundle{}, err
	}

	// Every bundle enters the rings at the internal one. There is no publish
	// path that reaches a whole fleet in a single step -- ADR-0004 §3. A
	// rollback is no exception: its content is older, but to every device
	// it is a new bundle like any other.
	if _, err = s.db.CreateRolloutWith(ctx, tenantID, record.ID, roll); err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: start rollout: %w", err)
	}

	s.notifier.Notify(tenantID, groupID, record.Version)
	return record, nil
}

// insertSigned allocates a version, stamps it and the compile time into the
// bundle, signs the result, and stores it.
//
// Two-step by necessity: the version must be inside the signed payload, and the
// version is only known once the database has allocated it. The store call
// takes the payload builder so both happen under the same advisory lock and the
// same transaction -- a bundle row can never exist with a signature over a
// different version.
func (s *Service) insertSigned(ctx context.Context, tenantID uuid.UUID, groupID, author *uuid.UUID,
	b policy.Bundle, meta store.BundleMeta, keyID uuid.UUID, signer *pki.SigningKey) (store.Bundle, error) {

	var built []byte
	record, err := s.db.InsertBundleWithMeta(ctx, tenantID, groupID, author, keyID, len(b.Policies), meta,
		func(version int64) (payload, signature []byte, err error) {
			b.Version = version
			b.CompiledAt = s.now().UTC()
			// Features is part of this single json.Marshal, so it is inside
			// the exact bytes signer.Sign covers -- no new signature or
			// channel. MaxBundleBytes still applies below (the feature maps
			// are tiny).
			payload, err = json.Marshal(b)
			if err != nil {
				return nil, nil, fmt.Errorf("bundle: marshal: %w", err)
			}
			if len(payload) > MaxBundleBytes {
				return nil, nil, fmt.Errorf("%w: %d bytes", ErrBundleTooLarge, len(payload))
			}
			built = payload
			return payload, signer.Sign(payload), nil
		})
	if err != nil {
		return store.Bundle{}, err
	}
	record.Payload = built
	return record, nil
}

// Latest returns the newest signed bundle for a device group, in the form an
// agent verifies.
func (s *Service) Latest(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (policy.SignedBundle, error) {
	record, err := s.db.LatestBundle(ctx, tenantID, groupID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Fall back to the tenant-wide bundle for a device whose group has never
		// had one published. Better than sending nothing: a device with no
		// policy enforces nothing.
		if groupID != nil {
			return s.Latest(ctx, tenantID, nil)
		}
		return policy.SignedBundle{}, ErrNoBundle
	}
	if err != nil {
		return policy.SignedBundle{}, err
	}

	return policy.SignedBundle{
		Version:   record.Version,
		KeyID:     record.SigningKeyID.String(),
		Payload:   record.Payload,
		Signature: record.Signature,
	}, nil
}

// LatestVersion reports the newest version available to a device group without
// reading the payload, which is what a long-poll checks on every wake-up.
func (s *Service) LatestVersion(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (int64, error) {
	sb, err := s.Latest(ctx, tenantID, groupID)
	if errors.Is(err, ErrNoBundle) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return sb.Version, nil
}

// LatestForRing returns the newest bundle a device in this ring may receive.
//
// This is the staged-delivery boundary. A bundle only becomes visible to a ring
// once its rollout has reached that ring, so a new bundle sitting in the canary
// is simply not returned to a device in the general population -- which keeps
// serving whatever last reached it.
func (s *Service) LatestForRing(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16) (policy.SignedBundle, error) {
	record, err := s.db.LatestBundleForRing(ctx, tenantID, groupID, ring)
	if errors.Is(err, pgx.ErrNoRows) {
		// Same fallback as Latest: a group nobody has published for gets the
		// tenant-wide bundle rather than nothing.
		if groupID != nil {
			return s.LatestForRing(ctx, tenantID, nil, ring)
		}
		return policy.SignedBundle{}, ErrNoBundle
	}
	if err != nil {
		return policy.SignedBundle{}, err
	}

	return policy.SignedBundle{
		Version:   record.Version,
		KeyID:     record.SigningKeyID.String(),
		Payload:   record.Payload,
		Signature: record.Signature,
	}, nil
}
