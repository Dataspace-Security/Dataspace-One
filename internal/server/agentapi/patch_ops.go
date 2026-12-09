package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The device's side of the patch operations added for PRD 22, 35, 41 and 42:
// the answers to wake, diagnostics and encryption commands reach the patch
// service, and the person at a device reads the self-service catalogue and
// asks for an app. The device always comes from its certificate.

// PatchCommandAnswerer settles a device's answer to a patch-plane command
// (wake, diagnostics, encryption). Found by type assertion on SetPatch's
// value; *patch.Service implements it.
type PatchCommandAnswerer interface {
	CommandAnswered(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) error
}

// PatchCatalogue is the self-service catalogue as a device sees it.
type PatchCatalogue interface {
	DeviceCatalogue(ctx context.Context, tenantID, deviceID uuid.UUID) ([]patchsvc.CatalogueApp, error)
	RequestApp(ctx context.Context, tenantID, deviceID, appID uuid.UUID, requestedBy, note string) (patchsvc.AppRequest, error)
}

const (
	patchCataloguePath        = "/api/agent/v1/patch/catalogue"
	patchCatalogueRequestPath = "/api/agent/v1/patch/catalogue/request"
)

// patchCommandAnswered passes a command's answer on. A failure is logged:
// the command itself is already recorded.
func (s *Server) patchCommandAnswered(ctx context.Context, device tenancy.Device, commandID uuid.UUID, res protocol.CommandResult) {
	a, ok := s.patch.(PatchCommandAnswerer)
	if !ok {
		return
	}
	if err := a.CommandAnswered(ctx, device.TenantID, device.DeviceID, commandID, res); err != nil {
		s.log.Error("record patch command answer", "err", err, "device_id", device.DeviceID)
	}
}

func (s *Server) handlePatchCatalogue(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	c, ok := s.patch.(PatchCatalogue)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}
	apps, err := c.DeviceCatalogue(r.Context(), device.TenantID, device.DeviceID)
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

type catalogueRequest struct {
	AppID       string `json:"app_id"`
	RequestedBy string `json:"requested_by"`
	Note        string `json:"note"`
}

func (s *Server) handlePatchCatalogueRequest(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	c, ok := s.patch.(PatchCatalogue)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}
	var req catalogueRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	appID, err := uuid.Parse(req.AppID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed app_id")
		return
	}
	out, err := c.RequestApp(r.Context(), device.TenantID, device.DeviceID, appID, req.RequestedBy, req.Note)
	if errors.Is(err, patchsvc.ErrConflict) {
		writeError(w, http.StatusConflict, "this app has already been asked for on this device")
		return
	}
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}
