package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// PUT /api/v1/devices/{id}/network-observer {"on": true|false} (admin):
// designate a device to report its local network's neighbours for discovery
// (PRD 33, 0418). Passive -- the agent reports what its operating system
// already knows -- and opt-in per device.
func (s *Server) handleSetNetworkObserver(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var in struct {
		On bool `json:"on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.db.SetNetworkObserver(r.Context(), p.TenantID, deviceID, in.On); errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device.network_observer", "device", deviceID.String(), map[string]any{"on": in.On})
	writeJSON(w, r, http.StatusOK, map[string]any{"network_observer": in.On})
}

// GET /api/v1/discovery/network-observers (admin): the devices reporting
// their local network.
func (s *Server) handleListNetworkObservers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.ListNetworkObservers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"observers": out})
}
