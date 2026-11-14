package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/fingerprint"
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
// group, signs it, and stores it.
//
// Compilation reads each policy at its current published version and embeds
// that version number. An incident can then cite exactly what was in force,
// and a policy edited after a bundle was cut does not retroactively change what
// the fleet was enforcing.
func (s *Service) Publish(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID,
	author *uuid.UUID) (store.Bundle, error) {

	policies, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: read policies: %w", err)
	}

	compiled := make([]policy.Policy, 0, len(policies))
	for _, p := range policies {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return store.Bundle{}, fmt.Errorf("bundle: policy %s version %d is not decodable: %w",
				p.ID, p.Version, err)
		}
		compiled = append(compiled, policy.Policy{
			ID:         p.ID.String(),
			Version:    p.Version,
			Name:       p.Name,
			Enabled:    true,
			Severity:   p.Severity,
			Order:      p.Order,
			Match:      doc.Match,
			Action:     doc.Action,
			Exceptions: doc.Exceptions,
		})
	}

	key, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	signer, err := pki.LoadSigningKey(ctx, key.PublicKey, key.PrivateKey, s.sealer)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: load signing key: %w", err)
	}

	// Indexes are loaded before signing so the bundle a device verifies is the
	// bundle it can evaluate: a policy naming a dataset whose index arrived on
	// its own timeline would silently match nothing until it turned up.
	indexes, err := s.datasetsFor(ctx, tenantID, compiled)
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
	// The tenant's own detectors travel with the policies that name them.
	customs, err := s.db.ListCustomDetectors(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: custom detectors: %w", err)
	}
	specs := make([]detection.PatternSpec, 0, len(customs))
	for _, c := range customs {
		specs = append(specs, c.Spec())
	}

	// The group's effective feature set rides inside the same signed payload,
	// resolved before signing for the same reason the indexes are: a device
	// that verifies the bundle holds its entitlements too (see features.go).
	features, err := s.featuresFor(ctx, tenantID, groupID)
	if err != nil {
		return store.Bundle{}, err
	}

	record, err := s.insertSigned(ctx, tenantID, groupID, author, compiled, indexes, fingerprints, labels, specs, features, key.ID, signer)
	if err != nil {
		return store.Bundle{}, err
	}

	// Every bundle enters the rings at the internal one. There is no publish
	// path that reaches a whole fleet in a single step -- ADR-0004 §3.
	if _, err := s.db.CreateRollout(ctx, tenantID, record.ID, true); err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: start rollout: %w", err)
	}

	s.notifier.Notify(tenantID, groupID, record.Version)
	return record, nil
}

// insertSigned allocates a version, builds and signs the payload for it, and
// stores the result.
//
// Two-step by necessity: the version must be inside the signed payload, and the
// version is only known once the database has allocated it. The store call
// takes the payload builder so both happen under the same advisory lock and the
// same transaction -- a bundle row can never exist with a signature over a
// different version.
func (s *Service) insertSigned(ctx context.Context, tenantID uuid.UUID, groupID, author *uuid.UUID,
	policies []policy.Policy, indexes []edm.Index, fingerprints []fingerprint.Index,
	labels []detection.Label, customs []detection.PatternSpec, features map[string]map[string]bool,
	keyID uuid.UUID, signer *pki.SigningKey) (store.Bundle, error) {

	var built []byte
	record, err := s.db.InsertBundleFunc(ctx, tenantID, groupID, author, keyID, len(policies),
		func(version int64) (payload, signature []byte, err error) {
			b := policy.Bundle{
				TenantID:       tenantID.String(),
				Version:        version,
				CompiledAt:     s.now().UTC(),
				Policies:       policies,
				DefaultVerdict: policy.Log,
				// Fail open unless the tenant has explicitly chosen otherwise;
				// see docs/adr/0004-agent-safety.md.
				FailOpen:        true,
				Datasets:        indexes,
				Fingerprints:    fingerprints,
				Labels:          labels,
				Content:         s.content,
				CustomDetectors: customs,
				// Features is part of this single json.Marshal, so it is inside
				// the exact bytes signer.Sign covers -- no new signature or
				// channel. MaxBundleBytes still applies below (the feature maps
				// are tiny).
				Features: features,
			}
			if groupID != nil {
				b.DeviceGroupID = groupID.String()
			}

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
