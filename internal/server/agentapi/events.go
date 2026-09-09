package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
)

// handleEvents accepts a batch of events from an authenticated agent.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "event ingest is not configured")
		return
	}

	var batch protocol.EventBatch
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	ack, err := s.ingest.Ingest(r.Context(), device, batch)
	if err != nil {
		switch {
		case errors.Is(err, ingest.ErrEmptyBatch):
			writeError(w, http.StatusBadRequest, "batch contains no events")
		case errors.Is(err, ingest.ErrBatchTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		default:
			// A storage failure is ours. Answering 5xx rather than a partial
			// acknowledgement is what keeps the events spooled on the endpoint
			// instead of being dropped on our floor.
			s.log.Error("ingest failed", "err", err, "device_id", device.DeviceID)
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	writeJSON(w, http.StatusOK, ack)
}
