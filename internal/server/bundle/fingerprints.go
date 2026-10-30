package bundle

import (
	"context"

	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/google/uuid"
)

// FingerprintSource supplies document fingerprints at compile time. Mirrors
// DatasetSource's own shape and reasoning: an interface rather than a
// concrete dependency, so a tenant with none configured is served by a nil
// source with no branching at the call site.
type FingerprintSource interface {
	Indexes(ctx context.Context, tenantID uuid.UUID) ([]fingerprint.Index, error)
}

// fingerprintsFor loads every fingerprint the tenant has configured.
//
// Unlike datasetsFor, there is nothing to prune against: v1 has no policy
// condition that names a fingerprint (see
// internal/agent/decision/fingerprints.go), so a bundle always carries all
// of them, bounded only by MaxBundleBytes' own check on the whole payload --
// the same bound that would refuse an oversized policy set refuses an
// oversized fingerprint set for the same reason.
func (s *Service) fingerprintsFor(ctx context.Context, tenantID uuid.UUID) ([]fingerprint.Index, error) {
	if s.fingerprints == nil {
		return nil, nil
	}
	return s.fingerprints.Indexes(ctx, tenantID)
}
