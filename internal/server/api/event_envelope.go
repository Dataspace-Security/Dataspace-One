package api

import (
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleCorrelatedEvents lists the events of one user action: every event
// sharing a correlation id (PRD 50), oldest first. The console's event and
// incident views link here so "this copy" reads as one action of forty files
// rather than forty rows.
//
// Readable by any role that can read events, like the event list itself. It
// returns no actor and no evidence, only what the event list already shows
// for each row.
func (s *Server) handleCorrelatedEvents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > ingest.MaxCorrelationIDLen {
		writeError(w, r, http.StatusBadRequest, "malformed correlation id")
		return
	}
	events, total, err := s.db.EventsByCorrelation(r.Context(), tenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"correlation_id": id, "events": events, "total": total,
		"truncated": total > len(events), "limit": store.MaxCorrelatedEvents,
	})
}
