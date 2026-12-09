package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleDeviceEventDrops lists the reports a device made of events its
// offline buffer lost (0470), newest first: the record behind the device's
// events_dropped total. Read like the device's check-ins: anyone who can see
// the device can see what it lost.
func (s *Server) handleDeviceEventDrops(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	rows, err := s.db.EventDrops(r.Context(), tenantID, deviceID, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.EventDrop{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"drops": rows})
}
