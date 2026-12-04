package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

func (s *Server) handleGetAITranscriptSetting(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	on, err := s.db.AITranscript(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"enabled": on})
}

func (s *Server) handlePutAITranscriptSetting(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "ai_transcript.put", nil, nil, "keep AI prompt text") {
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.db.SetAITranscript(r.Context(), p.TenantID, in.Enabled); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"enabled": in.Enabled}
	if !in.Enabled {
		detail["purged"] = true // SetAITranscript deletes kept bodies on opt-out
	}
	published := s.republishAgentBundle(r.Context(), p.TenantID, p.UserID)
	detail["bundle_published"] = published
	s.auditOn(r, p, "ai_transcript.put", "ai_transcript", p.TenantID.String(), detail)
	writeJSON(w, r, http.StatusOK, map[string]any{"enabled": in.Enabled, "bundle_published": published})
}

func (s *Server) handleEventTranscript(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed event id")
		return
	}
	if !p.MayViewEvidence {
		s.auditOn(r, p, "transcript.denied", "event", eventID.String(), nil)
		writeError(w, r, http.StatusForbidden, "viewing a transcript requires the evidence grant")
		return
	}
	body, err := s.db.EventTranscript(r.Context(), p.TenantID, eventID)
	if errors.Is(err, store.ErrNoTranscript) {
		writeError(w, r, http.StatusNotFound, "no transcript was kept for that event")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "transcript.read", "event", eventID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"text": body})
}
