package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// tamperPath is where an agent files a tamper report: an uninstall refused
// for want of a code, or one done with it. Config and service tampering ride
// on the heartbeat's health instead, because they are states, not events.
const tamperPath = "/api/agent/v1/tamper"

// SetTamper wires signed agent settings and tamper reports. Set once at
// startup, like SetWebhooks; nil-safe at every call site.
func (s *Server) SetTamper(t *tamper.Service) { s.tamper = t }

// answerTamper adds the tamper service's part to a heartbeat response.
//
// A failure is logged and the heartbeat still answers: the kill switch rides on
// the same response, and losing it to a settings fault would be the worse
// outcome. The agent keeps the settings it has and asks again next beat.
func (s *Server) answerTamper(ctx context.Context, device tenancy.Device, hb protocol.Heartbeat, resp *heartbeatResponse) {
	if s.tamper == nil {
		return
	}
	ans, err := s.tamper.Heartbeat(ctx, device, hb)
	if err != nil {
		s.log.Warn("could not answer agent settings", "err", err, "device_id", device.DeviceID)
		return
	}
	resp.Settings = ans.Settings
	resp.RenewCertificate = resp.RenewCertificate || ans.RenewCertificate
}

func (s *Server) handleTamperReport(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.tamper == nil {
		writeError(w, http.StatusServiceUnavailable, "tamper reports are not configured")
		return
	}
	var report protocol.TamperReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	// The device comes from the certificate, never the body.
	rec, err := s.tamper.Report(r.Context(), device, report)
	switch {
	case errors.Is(err, tamper.ErrUnknownKind):
		writeError(w, http.StatusBadRequest, "unknown report kind")
		return
	case err != nil:
		s.log.Error("tamper report failed", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": rec.ID})
}
