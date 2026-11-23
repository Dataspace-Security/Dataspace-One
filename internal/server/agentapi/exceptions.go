package agentapi

import (
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// SetExceptions wires the per-device exceptions document. Set once at
// startup, like SetTamper; nil leaves the route answering 503.
func (s *Server) SetExceptions(e *exceptions.Service) { s.exceptions = e }

// handleExceptions answers an agent's fetch of its exceptions document:
// GET /api/agent/v1/exceptions?seq=N, where N is the Seq of the document it
// holds (0 for none). 204 when that is still the current one; otherwise the
// signed document. Scoped to the device on the certificate: there is no way
// to ask for another device's.
func (s *Server) handleExceptions(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if !s.exceptions.Ready() {
		writeError(w, http.StatusServiceUnavailable, "exceptions are not configured on this server")
		return
	}
	var held int64
	if v := r.URL.Query().Get("seq"); v != "" {
		if held, err = strconv.ParseInt(v, 10, 64); err != nil || held < 0 {
			writeError(w, http.StatusBadRequest, "malformed seq")
			return
		}
	}
	doc, err := s.exceptions.DocumentFor(r.Context(), device.TenantID, device.DeviceID, held)
	if err != nil {
		s.log.Error("exceptions document", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if doc == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, *doc)
}
