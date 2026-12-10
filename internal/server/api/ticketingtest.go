package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/jackc/pgx/v5"
)

// handleTestTicketingDestination: POST /api/v1/ticketing/{name}/test.
//
// "Test connection" for a ServiceNow or Jira destination: one harmless
// authenticated read with the stored credential (ticketing.Test), so an
// administrator learns a wrong password, a project the account cannot see
// or an unreachable instance now rather than from the first incident that
// fails to open a record. Nothing is created on the far side, so the
// destination's health and ticket count are left alone; the answer is the
// result. A webhook destination is refused: its only "test" would be a
// ticket.
func (s *Server) handleTestTicketingDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureTicketing) {
		return
	}
	stored, err := s.db.TicketingDestinationByName(r.Context(), p.TenantID, r.PathValue("name"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	if !ticketing.Native(stored.Kind) {
		writeError(w, r, http.StatusBadRequest,
			"only ServiceNow, Jira, Freshservice and Zendesk destinations can be tested; a webhook's only test would file a ticket")
		return
	}
	dest, err := s.automation.Destination(r.Context(), stored)
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	detail, testErr := ticketing.Test(ctx, dest)

	s.auditOn(r, p, "ticketing.test", "ticketing_destination", stored.Name, map[string]any{
		"kind": stored.Kind, "ok": testErr == nil,
	})
	if testErr != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": testErr.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "detail": detail})
}
