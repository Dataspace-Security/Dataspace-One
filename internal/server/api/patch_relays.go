package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Patch relays (feature 35, 0428): an enrolled device chosen to serve package
// bytes to its site. Reading needs patch read access; choosing a relay is a
// deployment act (it opens a listening port on that device, through its
// signed ops document) and is audited.

func (s *Server) handleListPatchRelays(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	relays, err := s.db.PatchRelays(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(relays))
	for _, rl := range relays {
		out = append(out, map[string]any{
			"device_id": rl.DeviceID, "hostname": rl.Hostname, "site": rl.Site, "port": rl.Port,
			"gateway": rl.Gateway, "cache_mb": rl.CacheMB, "address": rl.Address,
			"url": rl.RelayURL(), "created_at": rl.CreatedAt, "created_by": rl.CreatedBy,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"relays": out})
}

func (s *Server) handleSetPatchRelay(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("device"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var req struct {
		Port    int  `json:"port"`
		Gateway bool `json:"gateway"`
		CacheMB int  `json:"cache_mb"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Port == 0 {
		req.Port = 8743
	}
	if req.CacheMB == 0 {
		req.CacheMB = 20480
	}
	if req.Port < 1024 || req.Port > 65535 {
		writeError(w, r, http.StatusBadRequest, "port must be between 1024 and 65535")
		return
	}
	if req.CacheMB < 512 || req.CacheMB > 1048576 {
		writeError(w, r, http.StatusBadRequest, "cache must be between 512 MB and 1 TB")
		return
	}
	rl, err := s.db.SetPatchRelay(r.Context(), p.TenantID, id, req.Port, req.Gateway, req.CacheMB, p.Email)
	switch {
	case errors.Is(err, store.ErrNoPatchSite):
		writeError(w, r, http.StatusConflict, "this device has not checked in for patching yet, so its site is not known")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "patch.relay_set", "device", id.String(), map[string]any{
		"site": rl.Site, "port": rl.Port, "gateway": rl.Gateway, "cache_mb": rl.CacheMB,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"device_id": rl.DeviceID, "hostname": rl.Hostname, "site": rl.Site, "port": rl.Port,
		"gateway": rl.Gateway, "cache_mb": rl.CacheMB, "address": rl.Address, "url": rl.RelayURL(),
	})
}

func (s *Server) handleRemovePatchRelay(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("device"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	removed, err := s.db.RemovePatchRelay(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !removed {
		writeError(w, r, http.StatusNotFound, "this device is not a relay")
		return
	}
	s.auditOn(r, p, "patch.relay_removed", "device", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

// Device-to-device sharing (0429): per site, every device serves what it has
// downloaded to the site's other devices.

func (s *Server) handleListPeerSharing(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	sites, err := s.db.PeerSharingSites(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if sites == nil {
		sites = []store.PeerSharing{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleSetPeerSharing(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	site := strings.TrimSpace(r.PathValue("site"))
	if site == "" || len(site) > 128 {
		writeError(w, r, http.StatusBadRequest, "a site name is required")
		return
	}
	var req struct {
		Port    int `json:"port"`
		CacheMB int `json:"cache_mb"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Port == 0 {
		req.Port = 8743
	}
	if req.CacheMB == 0 {
		req.CacheMB = 4096
	}
	if req.Port < 1024 || req.Port > 65535 || req.CacheMB < 256 || req.CacheMB > 1048576 {
		writeError(w, r, http.StatusBadRequest, "port must be 1024-65535 and the cache 256 MB to 1 TB")
		return
	}
	if err := s.db.SetPeerSharing(r.Context(), p.TenantID, site, req.Port, req.CacheMB, p.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "patch.peer_sharing_on", "site", site, map[string]any{"port": req.Port, "cache_mb": req.CacheMB})
	writeJSON(w, r, http.StatusOK, map[string]any{"site": site, "port": req.Port, "cache_mb": req.CacheMB})
}

func (s *Server) handleRemovePeerSharing(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	site := r.PathValue("site")
	removed, err := s.db.RemovePeerSharing(r.Context(), p.TenantID, site)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !removed {
		writeError(w, r, http.StatusNotFound, "sharing is not on for this site")
		return
	}
	s.auditOn(r, p, "patch.peer_sharing_off", "site", site, nil)
	w.WriteHeader(http.StatusNoContent)
}
