package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
)

// requireDevice rejects any request without a verified client certificate that
// maps to a live device record.
func (s *Server) requireDevice(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device, err := s.svc.Authenticate(r.Context(), r.TLS)
		if err != nil {
			// The agent gets one answer for all of them; the reason is logged.
			// A device whose certificate was revoked must not be able to tell
			// that apart from one that was never issued.
			s.log.Info("agent authentication failed", "err", err, "path", r.URL.Path)
			writeError(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		h(w, r.WithContext(tenancy.WithDevice(r.Context(), device)))
	})
}

// handleEnroll exchanges an enrollment token and a CSR for a certificate.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	result, err := s.svc.Enroll(r.Context(), enrollment.Request{
		Token:        req.EnrollmentToken,
		MachineID:    req.MachineID,
		Hostname:     req.Hostname,
		OS:           req.OS,
		OSVersion:    req.OSVersion,
		AgentVersion: req.AgentVersion,
		CSR:          req.CSR,
	})
	if err != nil {
		if errors.Is(err, enrollment.ErrRejected) {
			// 403, not 401: there is no credential the caller could add to a
			// WWW-Authenticate challenge, and a bad token should not make an
			// installer retry a prompt loop.
			writeError(w, http.StatusForbidden, "enrollment rejected")
			return
		}
		s.log.Error("enrollment failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, protocol.EnrollResponse{
		DeviceID:         result.DeviceID.String(),
		Certificate:      result.CertificateDER,
		CAChain:          result.CACertDER,
		SigningPublicKey: result.SigningPublicKey,
		ServerTime:       result.ServerTime,
		BundleVersion:    result.BundleVersion,
	})
}

type renewRequest struct {
	CSR []byte `json:"csr"`
}

// handleRenew issues a fresh certificate to a device that authenticated with
// its current one. No enrollment token is involved: possession of the existing
// key is the credential.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var req renewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	result, err := s.svc.Renew(r.Context(), device, req.CSR)
	if err != nil {
		if errors.Is(err, enrollment.ErrRejected) {
			writeError(w, http.StatusBadRequest, "certificate request rejected")
			return
		}
		s.log.Error("renewal failed", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		DeviceID:    result.DeviceID.String(),
		Certificate: result.CertificateDER,
		CAChain:     result.CACertDER,
		ServerTime:  result.ServerTime,
	})
}

type heartbeatResponse struct {
	ServerTime time.Time `json:"server_time"`
	// RenewCertificate tells the agent to renew now. The server decides, rather
	// than each agent deciding from its own clock, so a fleet with skewed
	// clocks still renews on schedule.
	RenewCertificate bool      `json:"renew_certificate"`
	CertNotAfter     time.Time `json:"cert_not_after"`
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var hb protocol.Heartbeat
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	now := time.Now()
	// The device id comes from the certificate, never from the body: an agent
	// does not get to report health on another device's behalf.
	if err := s.db.Heartbeat(r.Context(), device.TenantID, device.DeviceID, now, hb.BundleVersion); err != nil {
		s.log.Error("heartbeat failed", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, heartbeatResponse{
		ServerTime:       now,
		RenewCertificate: shouldRenew(device, now),
		CertNotAfter:     device.CertNotAfter,
	})
}

// shouldRenew mirrors pki.ShouldRenew using only what the authenticated context
// carries, so the handler does not have to re-parse the certificate.
func shouldRenew(d tenancy.Device, now time.Time) bool {
	remaining := d.CertNotAfter.Sub(now)
	return remaining < pki.DeviceCertValidity/2
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
