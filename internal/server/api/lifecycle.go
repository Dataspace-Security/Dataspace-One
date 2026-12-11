package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Taking a device out of service.
//
// The machinery for this was complete before these handlers existed: the mTLS
// path refuses a revoked certificate, the store could set revoked_at, and the
// agent stops rather than retrying when it is rejected. What was missing was any
// way to ask for it. A security product whose answer to "a laptop was stolen" is
// "wait thirty days for the certificate to expire" is not one a bank buys.
//
// Two verbs, because they are two situations. See the header of
// 0019_device_retirement.sql.

type deviceActionRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) deviceIDOr400(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) reasonOr400(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req deviceActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return "", false
	}
	if req.Reason == "" {
		// Required, not defaulted. "Retired" with no reason is a row an auditor
		// cannot use, and the case this exists for is exactly the one where
		// somebody later needs to know what was believed at the time.
		writeError(w, r, http.StatusBadRequest, "a reason is required")
		return "", false
	}
	if len(req.Reason) > store.RetirementReasonMax {
		writeError(w, r, http.StatusBadRequest, "the reason is too long")
		return "", false
	}
	return req.Reason, true
}

// handleRetireDevice revokes the device's certificates and blocks re-enrollment.
//
// This is the stolen-laptop control. Admin-only and audited: it cuts a machine
// off the fleet, and doing it to the wrong device is a support call.
func (s *Server) handleRetireDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	reason, ok := s.reasonOr400(w, r)
	if !ok {
		return
	}

	revoked, err := s.db.RetireDevice(r.Context(), p.TenantID, deviceID, reason, &p.UserID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device, or it is already retired")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.retire", "device", deviceID.String(), map[string]any{
		"reason":               reason,
		"certificates_revoked": revoked,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"retired":              deviceID,
		"certificates_revoked": revoked,
	})
}

// handleReinstateDevice lets a retired machine enroll again.
//
// It does not un-revoke anything, and the response says so. A certificate
// revoked because a laptop was believed stolen does not become trustworthy
// because the laptop came back.
func (s *Server) handleReinstateDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}

	if err := s.db.ReinstateDevice(r.Context(), p.TenantID, deviceID); err != nil {
		if errors.Is(err, store.ErrDeviceNotFound) {
			writeError(w, r, http.StatusNotFound, "no such device, or it is not retired")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.reinstate", "device", deviceID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"reinstated": deviceID,
		"note":       "Its certificates stay revoked, so the device must enroll again to get a new one.",
	})
}

// handleRevokeDeviceCertificates cuts off the current credential without
// retiring the machine.
//
// The suspected-key-compromise case: the machine is still ours and IT will
// re-enroll it. Separate from retirement so that forcing a reissue does not
// require blocking a device somebody is about to hand back to its user.
func (s *Server) handleRevokeDeviceCertificates(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	reason, ok := s.reasonOr400(w, r)
	if !ok {
		return
	}

	revoked, err := s.db.RevokeDeviceCertificatesFor(r.Context(), p.TenantID, deviceID, reason)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.revoke_certificates", "device", deviceID.String(), map[string]any{
		"reason":               reason,
		"certificates_revoked": revoked,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"device":               deviceID,
		"certificates_revoked": revoked,
		"note":                 "the machine may enroll again with a valid token",
	})
}

// handleGetDevice returns one device with the facts the retire control needs.
//
// The live certificate count is here rather than inferred by the console,
// because the honest question before cutting a machine off is what is actually
// being cut off -- and "0 certificates" means the agent never finished enrolling,
// which is a different conversation.
func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}

	device, err := s.db.DeviceByID(r.Context(), tenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	live, err := s.db.LiveCertificateCount(r.Context(), tenantID, deviceID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"device":            device,
		"live_certificates": live,
	})
}

// handleDeviceCheckins is the device's check-in history: time, agent version,
// policy version. Empty when none has been recorded yet.
func (s *Server) handleDeviceCheckins(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	rows, err := s.db.Checkins(r.Context(), tenantID, deviceID, 48)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.Checkin{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"checkins": rows})
}

// handleRestartAgent: POST /api/v1/devices/{id}/agent-restart. "Restart
// agent" on the device page: the DSS ONE service restarts, and only it; the
// computer and the person's work are untouched. Delivered on the agent's next
// check-in (at once when it is connected).
func (s *Server) handleRestartAgent(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if s.commands == nil {
		writeError(w, r, http.StatusServiceUnavailable, "agent commands are not configured")
		return
	}
	device, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if device.RetiredAt != nil || device.UninstalledAt != nil {
		writeError(w, r, http.StatusConflict, "this device no longer runs the agent")
		return
	}
	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, protocol.CommandKindRestartAgent, json.RawMessage(`{}`), &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
	s.auditOn(r, p, "device.restart_agent", "device", deviceID.String(), map[string]any{
		"command_id": cmd.ID,
	})
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"command_id": cmd.ID,
		"status":     "pending",
	})
}

// handleRemoveAgent queues a command that asks the agent to remove itself
// from the machine. Retire revokes certificates and leaves the software
// installed; this is the other verb. The agent reports the removal when it
// has taken the service out. An agent that is off does it at its next check-in.
func (s *Server) handleRemoveAgent(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	reason, ok := s.reasonOr400(w, r)
	if !ok {
		return
	}
	if s.commands == nil {
		writeError(w, r, http.StatusServiceUnavailable, "agent commands are not configured")
		return
	}

	device, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if device.RetiredAt != nil {
		writeError(w, r, http.StatusConflict, "this device is retired; the agent is no longer allowed to check in")
		return
	}
	if device.UninstalledAt != nil {
		writeError(w, r, http.StatusConflict, "this agent has already reported that it was removed")
		return
	}

	payload, err := json.Marshal(protocol.RemoveAgentPayload{Reason: reason})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, protocol.CommandKindRemoveAgent, payload, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
	s.auditOn(r, p, "device.remove_agent", "device", deviceID.String(), map[string]any{
		"reason":     reason,
		"command_id": cmd.ID,
	})
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"command_id": cmd.ID,
		"status":     "pending",
	})
}
