package api

import (
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// handleIncidentStatusHistory returns an incident's lifecycle (PRD 51): every
// status change with who made it and why (0451), the status it is in now, and
// the statuses it may move to from there -- the server's transition table, so
// the console offers only moves the server will accept rather than keeping a
// second copy of the rules that could drift.
//
// Readable by any role, like the notes: an auditor's job is reading how a
// case was handled.
func (s *Server) handleIncidentStatusHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}
	inc, err := s.db.GetIncident(r.Context(), tenantID, incidentID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	history, err := s.db.IncidentStatusHistory(r.Context(), tenantID, incidentID)
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if history == nil {
		history = []store.IncidentStatusChange{}
	}
	allowed := store.IncidentTransitionsFrom(inc.Status)
	if inc.Status == store.IncidentResolved {
		// Re-resolving corrects the verdict and is done through /resolve;
		// the table does not list a status as following itself.
		allowed = append(allowed, store.IncidentResolved)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":       inc.Status,
		"reopen_count": inc.ReopenCount,
		"allowed":      allowed,
		"history":      history,
	})
}
