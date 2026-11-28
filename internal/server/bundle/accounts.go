package bundle

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// corporateDomainsFor loads the tenant's corporate email domains, which
// destination.account compares a site's signed-in account against.
//
// Read at signing, for every bundle including a restore, the same as the
// content pack and the features: it is tenant configuration, not policy, and
// a restore that brought back last month's list would quietly reclassify
// accounts the administrator has since added. Empty is nil, so a tenant that
// never configured it gets a bundle byte-identical to before this existed.
func (s *Service) corporateDomainsFor(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	settings, err := s.db.AccountSettings(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: corporate domains: %w", err)
	}
	if len(settings.CorporateDomains) == 0 {
		return nil, nil
	}
	return settings.CorporateDomains, nil
}
