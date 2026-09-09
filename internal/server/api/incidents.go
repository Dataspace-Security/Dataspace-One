package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validResolutions = map[string]bool{
	"false_positive": true,
	"true_positive":  true,
	"accepted_risk":  true,
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	status := r.URL.Query().Get("status")
	switch status {
	case "", "new", "investigating", "resolved":
	default:
		writeError(w, r, http.StatusBadRequest, "unknown status filter")
		return
	}

	incidents, err := s.db.ListIncidents(r.Context(), tenantID, status, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"incidents": incidents})
}

type resolveRequest struct {
	Resolution string `json:"resolution"`
}

// handleResolveIncident closes an incident with an analyst's verdict.
//
// The resolution is a fixed vocabulary because it is the raw material for the
// compliance evidence: "how many alerts were false positives" has to be a
// countable number, not a free-text field.
func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// An auditor may read everything and change nothing.
	if p.Role == "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}

	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}

	var req resolveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !validResolutions[req.Resolution] {
		writeError(w, r, http.StatusBadRequest,
			"resolution must be false_positive, true_positive, or accepted_risk")
		return
	}

	if err := s.db.ResolveIncident(r.Context(), p.TenantID, incidentID, req.Resolution, p.UserID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"status": "resolved", "resolution": req.Resolution})
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	filter := store.EventFilter{Limit: queryLimit(r)}
	if raw := r.URL.Query().Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device_id")
			return
		}
		// Not a tenant escape: RLS scopes the query regardless, so an id from
		// another tenant simply matches nothing.
		filter.DeviceID = &id
	}
	if raw := r.URL.Query().Get("incident_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed incident_id")
			return
		}
		filter.IncidentID = &id
	}
	if raw := r.URL.Query().Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		filter.Since = &t
	}

	events, err := s.db.ListEvents(r.Context(), tenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"events": events})
}

func queryLimit(r *http.Request) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		return 0 // the store applies its own default
	}
	return n
}
