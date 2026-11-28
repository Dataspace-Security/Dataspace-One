package maintenance

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// shownUser is how a sweep's email or ticket names an incident's user: as
// recorded, or the tenant's pseudonym while "Show pseudonyms until a case
// is opened" is on and the case has not been opened (internal/server/
// people). A setting that cannot be read hides the user.
func shownUser(ctx context.Context, db *store.DB, sealer pki.Sealer, tenantID, incidentID uuid.UUID, ref string) string {
	view, err := people.NewResolver(db, sealer).ForTenant(ctx, tenantID)
	if err != nil {
		view = people.Opaque()
	}
	if !view.Pseudonymous() {
		return ref
	}
	revealed, err := db.RevealedIncidents(ctx, tenantID, []uuid.UUID{incidentID})
	if err != nil {
		revealed = nil
	}
	shown, _ := view.User(ref, revealed[incidentID])
	return shown
}

// withShownUser is inc with its user as shownUser names it, for the SLA
// email; the original is left alone for the notices that name it their own
// way.
func withShownUser(ctx context.Context, db *store.DB, sealer pki.Sealer, inc store.EscalatedIncident) store.EscalatedIncident {
	inc.UserRef = shownUser(ctx, db, sealer, inc.TenantID, inc.ID, inc.UserRef)
	return inc
}
