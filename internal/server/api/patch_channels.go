package api

import (
	"net/http"

	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
)

// The OS update channels (PRD 7.5, 7.6, 7.12): native-source packages and
// the Windows channel settings (internal/server/patch native.go and
// windows_channels.go).

func (s *Server) patchChannelRoutes() {
	s.mux.Handle("POST /api/v1/patch/native-packages", s.authenticated(s.handleCreateNativePackage))
	s.mux.Handle("GET /api/v1/patch/settings/windows-channels", s.authenticated(s.handleGetWindowsChannels))
	s.mux.Handle("PUT /api/v1/patch/settings/windows-channels", s.authenticated(s.handleSetWindowsChannels))
}

// handleCreateNativePackage admits a native-source package ("upgrade X to
// Y from the configured repositories", a WSUS update, a snap or flatpak
// pin, fwupd firmware) to the catalogue, quarantined. Admitting is intake,
// so it needs the intake permission; approving it is a separate step under
// the approval policy, as for a bundle.
func (s *Server) handleCreateNativePackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	var in patchsvc.NewNativePackage
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	pkg, err := s.patch.CreateNativePackage(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, pkg)
}

func (s *Server) handleGetWindowsChannels(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.WindowsChannels(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"settings": out, "ring_names": patchsvc.FleetRingNames})
}

func (s *Server) handleSetWindowsChannels(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var in patchsvc.WindowsChannels
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.patch.SetWindowsChannels(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"settings": out, "ring_names": patchsvc.FleetRingNames})
}
