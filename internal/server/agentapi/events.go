package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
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
		case errors.Is(err, ingest.ErrIngestRateLimited):
			// Not the agent's mistake, and not acknowledged: the batch stays
			// spooled and is retried, the same as a storage failure, except
			// the agent is told when to try again instead of guessing.
			w.Header().Set("Retry-After", strconv.Itoa(int(s.ingest.IngestRateLimitWindow().Seconds())))
			writeError(w, http.StatusTooManyRequests, "tenant ingest rate limit exceeded")
		default:
			// A storage failure is ours. Answering 5xx rather than a partial
			// acknowledgement is what keeps the events spooled on the endpoint
			// instead of being dropped on our floor.
			s.log.Error("ingest failed", "err", err, "device_id", device.DeviceID)
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	// The batch was accepted and stored in full, but the tenant crossed the
	// soft ingest threshold below its hard cap: hint a Retry-After on the 200
	// so the agent paces its spool before the hard cap starts refusing
	// batches. Nothing is dropped -- this is the opposite of the 429 path
	// above, which leaves the batch spooled; here the events are already
	// persisted and only the next poll is being slowed.
	if ack.Backpressure {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.ingest.IngestRateLimitWindow().Seconds())))
	}

	writeJSON(w, http.StatusOK, ack)
}
