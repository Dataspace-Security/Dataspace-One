package bundle

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// coachingFor loads the tenant's coaching settings: whether block and warn
// messages link to a coaching note, and the tenant's own wording for any.
//
// Read at signing, for every bundle including a restore, like the corporate
// domains: it is tenant configuration, not policy. Nil when the tenant has
// the defaults (coaching on, no override), so its bundle is byte-identical
// to one signed before this existed.
func (s *Service) coachingFor(ctx context.Context, tenantID uuid.UUID) (*policy.CoachingSettings, error) {
	settings, err := s.db.PrivacySettings(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: coaching settings: %w", err)
	}
	overrides, err := s.db.CoachingOverrides(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: coaching overrides: %w", err)
	}
	if settings.CoachingEnabled && len(overrides) == 0 {
		return nil, nil
	}
	out := &policy.CoachingSettings{Off: !settings.CoachingEnabled}
	for _, o := range overrides {
		if !coaching.Known(o.Topic) {
			continue
		}
		if out.Overrides == nil {
			out.Overrides = map[string]coaching.Override{}
		}
		out.Overrides[o.Topic] = coaching.Override{EN: o.TextEN, HI: o.TextHI}
	}
	return out, nil
}
