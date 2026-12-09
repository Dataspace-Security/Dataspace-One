package agentapi

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleFileKeys gives an enrolled device its workspace's file keys. The
// device is authenticated by its certificate; every enrolled device of the
// workspace may open the workspace's encrypted files, which is the point.
func (s *Server) handleFileKeys(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if !s.itops.Ready() {
		writeError(w, http.StatusServiceUnavailable, "file encryption needs a key encryption key on this server")
		return
	}
	keys, err := s.itops.FileKeys(r.Context(), device.TenantID)
	if err != nil {
		s.log.Error("file keys", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := protocol.FileKeys{Current: keys[0].ID}
	for _, k := range keys {
		out.Keys = append(out.Keys, protocol.FileKey{ID: k.ID, Key: k.Key})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
