package notify

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/google/uuid"
)

// Who is how a notice names the user an incident, event or request is
// about: as recorded, or the tenant's pseudonym while "Show pseudonyms
// until a case is opened" is on (internal/server/people). Every notice that
// names a user passes it through here first, so a feed, an email or a
// workspace channel never shows a name the console's own lists would hide.
// A setting that cannot be read hides the user.
func (s *Service) Who(ctx context.Context, tenantID uuid.UUID, ref string) string {
	if s == nil || s.db == nil {
		return ref
	}
	resolver := s.people
	if resolver == nil {
		resolver = people.NewResolver(s.db, s.sealer)
	}
	view, err := resolver.ForTenant(ctx, tenantID)
	if err != nil {
		view = people.Opaque()
	}
	shown, _ := view.User(ref, false)
	return shown
}
