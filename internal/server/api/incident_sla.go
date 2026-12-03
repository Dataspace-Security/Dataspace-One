package api

import (
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/slahours"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

func (s *Server) handleGetIncidentSLA(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	h, custom, err := s.db.IncidentSLA(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"high_hours": h.High, "medium_hours": h.Medium, "low_hours": h.Low, "custom": custom,
	})
}

func (s *Server) handlePutIncidentSLA(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "incident_sla.put", nil, nil, "set incident response hours") {
		return
	}
	var h slahours.Hours
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&h); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if _, err := slahours.Clean(h); err != nil {
		writeError(w, r, http.StatusBadRequest, "each window is between 1 and 720 hours")
		return
	}
	if err := s.db.SetIncidentSLA(r.Context(), p.TenantID, h); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "incident_sla.set", "incident_sla", p.TenantID.String(), map[string]any{
		"high_hours": h.High, "medium_hours": h.Medium, "low_hours": h.Low,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"high_hours": h.High, "medium_hours": h.Medium, "low_hours": h.Low, "custom": true,
	})
}
