package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

var quarantineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// handleQuarantineAction queues a release or delete of one file in a
// device's quarantine vault. The command carries a grant signed under the
// tenant key the agent pinned, naming the device, the entry and the action,
// so a forged command moves nothing. The vault id comes from the event that
// recorded the quarantine (verdict.quarantine_id).
func (s *Server) handleQuarantineAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	qid := r.PathValue("qid")
	if !quarantineIDRe.MatchString(qid) {
		writeError(w, r, http.StatusBadRequest, "malformed quarantine id")
		return
	}
	action := r.PathValue("action")
	if action != protocol.QuarantineRelease && action != protocol.QuarantineDelete {
		writeError(w, r, http.StatusNotFound, "no such quarantine action")
		return
	}
	reason, ok := s.reasonOr400(w, r)
	if !ok {
		return
	}
	if s.commands == nil || !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "quarantine actions need device commands and a key encryption key on this deployment")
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
		writeError(w, r, http.StatusConflict, "this device is retired")
		return
	}
	grant, err := s.itops.QuarantineGrant(r.Context(), p.TenantID, deviceID, qid, action)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	payload, err := json.Marshal(protocol.QuarantinePayload{Grant: grant})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, protocol.CommandKindQuarantine, payload, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
	s.auditOn(r, p, "device.quarantine."+action, "device", deviceID.String(), map[string]any{
		"quarantine_id": qid, "reason": reason, "command_id": cmd.ID,
	})
	writeJSON(w, r, http.StatusAccepted, map[string]any{"command_id": cmd.ID, "status": "pending"})
}
