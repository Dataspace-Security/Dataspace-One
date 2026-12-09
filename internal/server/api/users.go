package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// userRow is a tagged view of store.User for API responses. store.User
// itself carries no json tags, so returning it directly ships the bare Go
// field names (PascalCase) instead of this codebase's own snake_case
// convention -- handleListUsers did exactly that until this type existed.
// Shared with the DSAR export's own account field, which needed the same
// shape for the same reason.
type userRow struct {
	// Partner marks a partner user (PRD 45): someone from a managed service
	// provider, signed in through it, never directly.
	Partner         bool   `json:"partner,omitempty"`
	ID              string `json:"id"`
	Email           string `json:"email"`
	DisplayName     string `json:"display_name,omitempty"`
	Role            string `json:"role"`
	MayViewEvidence bool   `json:"may_view_evidence"`
	Disabled        bool   `json:"disabled"`
	// The Members page's own fields. RemovedAt is set for an account taken
	// out of the workspace (kept for the audit log, listed only with
	// ?include_removed=1); LastSeenAt is the newest sessions.last_seen_at
	// for the account, absent if it has never signed in; Auth is how the
	// tenant's members sign in -- "sso" when an identity provider is
	// configured, "email_code" otherwise -- a per-tenant fact repeated on
	// every row because the table shows it per row.
	RemovedAt  *time.Time `json:"removed_at,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	Auth       string     `json:"auth,omitempty"`
	// PendingRole is an Owner or Admin grant waiting for a second person
	// (M1): from the Members page, or from SSO, SAML or SCIM.
	PendingRole *pendingRole `json:"pending_role,omitempty"`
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
	// DataResidency is the tenant's residency pin (0088): the region its
	// objects may live in. The empty string is "no pin", which the storage
	// router answers with the deployment's home region -- so this field is
	// always present, and always the honest answer, whether or not one was
	// ever set.
	residency, err := s.db.DataResidency(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"id": t.ID, "slug": t.Slug, "name": t.Name, "edition": t.Edition,
		"data_residency": residency,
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
	includeRemoved := r.URL.Query().Get("include_removed") == "1"
	users, err := s.db.ListMembers(r.Context(), tenantID, includeRemoved)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	auth := "email_code"
	if _, err := s.db.OIDCConfigByTenant(r.Context(), tenantID); err == nil {
		auth = "sso"
	}

	// M1: an Owner or Admin grant waiting for a second person, shown on the
	// person it is for, whichever path asked for it.
	waiting := s.pendingGrantsByUser(r.Context(), tenantID)

	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		row := userRow{
			ID: u.ID.String(), Email: u.Email, DisplayName: u.DisplayName,
			Role: u.Role, MayViewEvidence: u.MayViewEvidence, Disabled: u.Disabled,
			RemovedAt: u.RemovedAt, LastSeenAt: u.LastSeenAt, Auth: auth, Partner: u.Partner,
		}
		if u.Partner {
			row.Auth = "partner"
		}
		if g, ok := waiting[u.ID]; ok && u.RemovedAt == nil {
			row.PendingRole = &pendingRole{ApprovalID: g.ApprovalID.String(), Role: g.Role, Via: g.Via, ExpiresAt: g.ExpiresAt}
		}
		rows = append(rows, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"users": rows})
}
