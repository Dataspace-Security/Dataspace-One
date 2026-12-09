package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleBaselineReport stores a device's configuration baseline evaluation
// and what it did about approved remediations (PRD 7.20). The device is the
// one on the certificate: it reports only its own results, and an order
// result changes only an open order of this device.
func (s *Server) handleBaselineReport(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	var rep protocol.BaselineReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.db.RecordBaselineReport(r.Context(), device.TenantID, device.DeviceID, rep)
	switch {
	case errors.Is(err, store.ErrBaselineInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.log.Error("baseline report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if out.Drifted > 0 {
		s.log.Info("baseline drift", "device_id", device.DeviceID, "changed", out.Drifted, "new_failures", out.NewFailures)
	}
	w.WriteHeader(http.StatusNoContent)
}
