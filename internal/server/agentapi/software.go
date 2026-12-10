package agentapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// MaxSoftwareItemsPerReport bounds one report. A laptop's Uninstall registry
// key runs to a few hundred entries; a few thousand covers a heavily
// provisioned machine without letting a malformed or hostile report allocate
// without limit.
const MaxSoftwareItemsPerReport = 5000

// handleSoftware records what a device has installed.
//
// The device comes from the certificate, never from the body -- the same rule
// handleFindings follows, and for the same reason: an agent does not get to
// report inventory on another device's behalf, and the replace-not-append
// storage below deletes rows, so a forged device id would wipe another
// endpoint's inventory rather than merely pollute it.
func (s *Server) handleSoftware(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var report protocol.SoftwareReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(report.Items) > MaxSoftwareItemsPerReport {
		writeError(w, http.StatusRequestEntityTooLarge, "too many items in one report")
		return
	}

	incoming := make([]store.IncomingSoftware, 0, len(report.Items))
	for _, it := range report.Items {
		if it.Name == "" {
			continue
		}
		incoming = append(incoming, store.IncomingSoftware{
			Name:      it.Name,
			Version:   it.Version,
			Publisher: it.Publisher,
		})
	}

	accepted, retired, err := s.db.ReplaceSoftware(r.Context(), device.TenantID, device.DeviceID, incoming)
	if err != nil {
		s.log.Error("store software report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Installed software is a dynamic-group fact (0571): re-place this
	// device now rather than at the next sweep.
	if _, err := s.db.EvaluateDynamicGroups(r.Context(), device.TenantID, &device.DeviceID, time.Now().UTC()); err != nil {
		s.log.Warn("evaluate dynamic groups after a software report", "err", err, "device_id", device.DeviceID)
	}

	writeJSON(w, http.StatusOK, protocol.SoftwareReportAck{Accepted: accepted, Retired: retired})
}
