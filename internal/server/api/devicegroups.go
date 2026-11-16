package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Device groups scope an enrollment token, and a policy bundle, to less than
// the whole fleet -- "publish this policy to the branch laptops only". Both
// of those already accept a device_group_id (createTokenRequest,
// publishRequest); what was missing was any way to make a group to name, so
// the capability was built end to end and unreachable.

const deviceGroupNameMax = 100

type createDeviceGroupRequest struct {
	Name string `json:"name"`
}

// handleListDeviceGroups returns the tenant's device groups.
//
// Not admin-gated: choosing a group when creating an enrollment token or
// publishing a bundle is exactly the read this feeds, and neither of those
// forms is itself readable by anything but an admin, so nothing is exposed
// here that the two write paths do not already gate.
func (s *Server) handleListDeviceGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	groups, err := s.db.ListDeviceGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if groups == nil {
		groups = []store.DeviceGroup{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"groups": groups})
}

// handleCreateDeviceGroup makes a new, empty device group.
//
// Admin-only: a group is what an enrollment token or a bundle publish scopes
// to, so creating one is provisioning infrastructure, the same class of
// action as minting an enrollment token.
func (s *Server) handleCreateDeviceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req createDeviceGroupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, r, http.StatusBadRequest, "a name is required")
		return
	}
	if len(name) > deviceGroupNameMax {
		writeError(w, r, http.StatusBadRequest, "the name is too long")
		return
	}

	group, err := s.db.CreateDeviceGroup(r.Context(), p.TenantID, name)
	if errors.Is(err, store.ErrDeviceGroupExists) {
		writeError(w, r, http.StatusConflict, "a device group with that name already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device_group.create", "device_group", group.ID.String(),
		map[string]any{"name": group.Name})
	writeJSON(w, r, http.StatusCreated, group)
}
