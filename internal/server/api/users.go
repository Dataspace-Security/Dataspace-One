package api

import (
	"net/http"

	"github.com/dataspace-security/dlp/internal/server/tenancy"
)

// userRow is a tagged view of store.User for API responses. store.User
// itself carries no json tags, so returning it directly ships the bare Go
// field names (PascalCase) instead of this codebase's own snake_case
// convention -- handleListUsers did exactly that until this type existed.
// Shared with the DSAR export's own account field, which needed the same
// shape for the same reason.
type userRow struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	DisplayName     string `json:"display_name,omitempty"`
	Role            string `json:"role"`
	MayViewEvidence bool   `json:"may_view_evidence"`
	Disabled        bool   `json:"disabled"`
}

// handleGetTenant answers "which tenant, and what edition" -- the one fact
// every console page implicitly assumes and none of them had asked for
// directly until the Users page below needed it for its own heading.
func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	t, err := s.db.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"id": t.ID, "slug": t.Slug, "name": t.Name, "edition": t.Edition,
	})
}

// handleListUsers lists this tenant's human console accounts -- never
// service accounts, which ListUsers itself excludes (see its own comment:
// the compliance probes that call it bound the *human* admin population, and
// a service account minted with a broad role would skew that silently).
//
// No role gate here: read-only, and role membership is governance-adjacent
// context an auditor legitimately needs too, the same reasoning already
// applied to the audit log and the Compliance Center. The console only
// surfaces this in the Administration section, but the API itself has never
// required admin -- narrowing that now would be a separate, considered
// change, not a side effect of finally giving this endpoint a console page.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	users, err := s.db.ListUsers(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		rows = append(rows, userRow{
			ID: u.ID.String(), Email: u.Email, DisplayName: u.DisplayName,
			Role: u.Role, MayViewEvidence: u.MayViewEvidence, Disabled: u.Disabled,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"users": rows})
}
