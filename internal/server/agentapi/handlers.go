package agentapi

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/enrollment"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// requireDevice rejects any request without a verified client certificate that
// maps to a live device record.
//
// The chain is built here from the presented certificate, not read from
// r.TLS.VerifiedChains: the listener verifies in VerifyPeerCertificate against
// the issuing tenant's CA (TLSConfig), and crypto/tls records no chain for a
// verification it did not run itself.
func (s *Server) requireDevice(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain, err := s.issuers.verifyPeer(r.Context(), r.TLS)
		var device tenancy.Device
		if err == nil {
			device, err = s.svc.AuthenticateChain(r.Context(), chain)
		}
		if err != nil {
			if !credentialFailure(err) {
				// The server could not check (database down, a replica
				// starting): 503, so the agent retries soon. A 401 here tells
				// a healthy device it was revoked, and it backs off.
				s.log.Warn("agent authentication unavailable", "err", err, "path", r.URL.Path)
				w.Header().Set("Retry-After", "30")
				writeError(w, http.StatusServiceUnavailable, "temporarily unavailable")
				return
			}
			// The agent gets one answer for every credential failure; the
			// reason is logged. A device whose certificate was revoked must
			// not be able to tell that apart from one that was never issued.
			s.log.Info("agent authentication failed", "err", err, "path", r.URL.Path)
			writeError(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		h(w, r.WithContext(tenancy.WithDevice(r.Context(), device)))
	})
}

// credentialFailure reports whether err says the presented certificate is not
// acceptable, as opposed to the server being unable to decide.
func credentialFailure(err error) bool {
	for _, target := range []error{
		enrollment.ErrNoClientCert,
		enrollment.ErrUnknownCA,
		enrollment.ErrCertNotRecorded,
		enrollment.ErrCertRevoked,
		errNoCandidateCA,
		errChainRejected,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// handleEnroll exchanges an enrollment token and a CSR for a certificate.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.checkEnrollRateLimit(w, r) {
		return
	}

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
		Instance:     req.Instance,
	})
	if err != nil {
		if errors.Is(err, enrollment.ErrRejected) {
			// 403, not 401: there is no credential the caller could add to a
			// WWW-Authenticate challenge, and a bad token should not make an
			// installer retry a prompt loop.
			writeError(w, http.StatusForbidden, "enrollment rejected")
			return
		}
		if errors.Is(err, enrollment.ErrDeviceQuota) {
			// The installer shows this sentence: it names the quota.
			writeError(w, http.StatusForbidden, strings.TrimPrefix(err.Error(), enrollment.ErrDeviceQuota.Error()+": "))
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
		PatchSigningKeys: result.PatchSigningKeys,
		PatchKeySeq:      result.PatchKeySeq,
		ServerTime:       result.ServerTime,
		BundleVersion:    result.BundleVersion,
	})
}

// handleReidentify gives a cloned machine its own device (PRD 32). The caller
// authenticated with the certificate it copied; the body describes the copy.
// Rate-limited with enrolment: each answer mints a device.
func (s *Server) handleReidentify(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if !s.checkEnrollRateLimit(w, r) {
		return
	}
	var req protocol.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	result, err := s.svc.Reidentify(r.Context(), device, enrollment.Request{
		MachineID:    req.MachineID,
		Hostname:     req.Hostname,
		OS:           req.OS,
		OSVersion:    req.OSVersion,
		AgentVersion: req.AgentVersion,
		CSR:          req.CSR,
	})
	if err != nil {
		if errors.Is(err, enrollment.ErrRejected) {
			writeError(w, http.StatusForbidden, "re-identification rejected")
			return
		}
		s.log.Error("re-identification failed", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, protocol.EnrollResponse{
		DeviceID:         result.DeviceID.String(),
		Certificate:      result.CertificateDER,
		CAChain:          result.CACertDER,
		SigningPublicKey: result.SigningPublicKey,
		PatchSigningKeys: result.PatchSigningKeys,
		PatchKeySeq:      result.PatchKeySeq,
		ServerTime:       result.ServerTime,
		BundleVersion:    result.BundleVersion,
	})
}

// handleRecover issues a fresh certificate to a device whose certificate has
// expired, on proof that it still holds the old private key. See
// protocol.RecoverRequest and enrollment.Service.Recover.
//
// It is anonymous at the transport -- an expired certificate fails the TLS
// handshake, which is the problem this solves -- so it is rate limited like
// enrollment, and every refusal is the same answer.
func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request) {
	var req protocol.RecoverRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	// Throttled on the caller, and on how many certificates this one has been
	// given; see checkRecoverRateLimit.
	if !s.checkRecoverRateLimit(w, r, req.Certificate) {
		return
	}
	refuse := func(reason error) {
		s.log.Warn("certificate recovery refused", "err", reason)
		writeError(w, http.StatusForbidden, "recovery refused")
	}

	leaf, err := x509.ParseCertificate(req.Certificate)
	if err != nil {
		refuse(err)
		return
	}
	chain, err := s.issuers.verifyAsIssued(r.Context(), []*x509.Certificate{leaf})
	if err != nil {
		refuse(err)
		return
	}
	result, err := s.svc.Recover(r.Context(), chain, req.CSR, req.Proof)
	if err != nil {
		if errors.Is(err, enrollment.ErrRejected) {
			refuse(err)
			return
		}
		s.log.Error("certificate recovery failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.recordRecovery(r, req.Certificate)
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		DeviceID:    result.DeviceID.String(),
		Certificate: result.CertificateDER,
		CAChain:     result.CACertDER,
		ServerTime:  result.ServerTime,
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
	// EnforcementDisabled is the kill switch. When set, the agent stops
	// applying verdicts and keeps reporting, so visibility survives whatever
	// incident caused the switch to be thrown.
	EnforcementDisabled bool   `json:"enforcement_disabled"`
	EnforcementReason   string `json:"enforcement_reason,omitempty"`
	// EnforcementUnknown says the switch could not be read for this answer:
	// the agent keeps its current stance instead of taking the zero value
	// above as "enforcement on".
	EnforcementUnknown bool `json:"enforcement_unknown,omitempty"`
	// AgentUpdate is the agent version this device's ring has been offered,
	// when it is not the one the device runs; see agentupdate.go.
	AgentUpdate *protocol.AgentUpdate `json:"agent_update,omitempty"`
	// Settings is a new signed agent settings document, sent only when the
	// one the agent reported holding is out of date (tamper.go).
	Settings *protocol.SignedAgentSettings `json:"settings,omitempty"`
	// HeartbeatSeconds is the interval the agent is asked to beat at
	// (HeartbeatInterval). Sent on every answer so a fleet installed with an
	// older default moves to this one without being reconfigured.
	HeartbeatSeconds int `json:"heartbeat_seconds,omitempty"`
	// NetworkObserver: an administrator designated this device to report
	// its neighbours (0418).
	NetworkObserver bool `json:"network_observer,omitempty"`
	// UpdateRequired: the agent's version is below the minimum supported one
	// (minversion.go).
	UpdateRequired *protocol.UpdateRequired `json:"update_required,omitempty"`
}

// HeartbeatInterval is the check-in interval agents are asked to use. Five
// minutes, the PRD's Part L figure: about 330 check-ins a second at 100,000
// endpoints, each jittered by +/-20% on the agent so a fleet restarted
// together does not stay in step. Three missed beats
// (coverage.GapMissedCheckins) are still noticed within about twenty minutes.
//
// The heartbeat no longer carries anything that has to arrive faster than
// this: policy comes on the /policy long-poll and the kill switch on the
// /commands long-poll as well as here, so lengthening the beat costs only how
// soon a silent machine is noticed (docs/SLO.md).
const HeartbeatInterval = 5 * time.Minute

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
	if hb.Health.VerdictTimeout > 0 {
		prev, err := s.db.DeviceVerdictTimeouts(r.Context(), device.TenantID, device.DeviceID)
		if err == nil && hb.Health.VerdictTimeout > prev {
			s.noteEnforcementFailOpen(r.Context(), device.TenantID, hb.Health.VerdictTimeout-prev)
		}
	}
	// The overload counter is the other fail-open route: the engine was
	// saturated and let the operation through without a decision at all.
	// Until 0370 it was counted on the device and never sent, so a cache-
	// miss wave that failed the whole fleet open left the console a healthy
	// green row.
	if hb.Health.VerdictOverload > 0 {
		prev, err := s.db.DeviceVerdictOverloads(r.Context(), device.TenantID, device.DeviceID)
		if err == nil && hb.Health.VerdictOverload > prev {
			s.noteEnforcementOverloaded(r.Context(), device.TenantID, hb.Health.VerdictOverload-prev)
		}
	}
	// The device id comes from the certificate, never from the body: an agent
	// does not get to report health on another device's behalf.
	if err := s.db.Heartbeat(r.Context(), device.TenantID, device.DeviceID, now,
		hb.BundleVersion, store.DeviceHealth{
			Crashes:         hb.Health.Crashes,
			VerdictTimeouts: hb.Health.VerdictTimeout,
			ExtensionOK:     hb.Health.ExtensionOK,
			ContentVersion:  hb.Health.ContentVersion,
			ContentRejected: hb.Health.ContentRejected,
			// Per-detector drops. An old agent's beat has the field unset,
			// and the store treats that as "leave what is stored" rather
			// than as a clean report.
			CustomRejected: hb.Health.CustomRejected,
			// Assigned, not accumulated, like verdict_timeouts: the agent's
			// counter counts since start, and a restart resets both the counter
			// and the stored figure. The delta test above only fires on a
			// rising counter, so restarts never re-alert.
			VerdictOverloads: hb.Health.VerdictOverload,
			ShimHealthy:      hb.Health.ShimHealthy,
			SpoolBytes:       hb.Health.SpoolBytes,
			UptimeSeconds:    hb.Health.UptimeSeconds,
			RSSBytes:         hb.Health.RSSBytes,
			CPUPercent:       hb.Health.CPUPercent,
			SpoolDepth:       hb.Health.SpoolDepth,
			// Clamped: this one is added to a stored total rather than
			// overwriting it, so a negative would let an endpoint erase its own
			// record of having lost data.
			EventsDropped:     max(0, hb.Health.EventsDropped),
			SpoolBlocked:      hb.Health.SpoolBlocked,
			InsecureTransport: hb.Health.InsecureTransport,
			UserMode:          hb.Health.UserMode,
			Mode:              hb.Mode,
			BrowserInstall:    browserInstall(hb.Health.BrowserInstall),
			OCR:               hb.Health.OCR,
			SecurityProducts:  securityProducts(hb.Health.SecurityProducts),
			// Loss counters (0403): cumulative since the agent started.
			EvalErrors:         hb.Health.EvalErrors,
			SpoolWriteFailures: hb.Health.SpoolWriteFailures,
			WatchOverflows:     hb.Health.WatchOverflows,
			VerdictFailOpen:    hb.Health.VerdictFailOpen,
			BrowserMissed:      hb.Health.BrowserMissed,
			IdentityCopied:     hb.Health.IdentityCopied, // PRD 32
			HeartbeatSeconds:   hb.Health.HeartbeatSeconds,
			AnnouncesDeparture: hb.Health.AnnouncesDeparture,
			Departing:          hb.Departing,
			DecisionP95Ms:      hb.Health.DecisionP95Ms,
			DecisionSamples:    hb.Health.DecisionSamples,
		}); err != nil {
		s.log.Error("heartbeat failed", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.db.RecordCheckin(r.Context(), device.TenantID, device.DeviceID, now, hb.AgentVersion, hb.BundleVersion); err != nil {
		s.log.Warn("could not record the check-in", "err", err, "device_id", device.DeviceID)
	}
	// Activity counts (0641): deltas since the agent's last acknowledged beat.
	// Best effort, after the beat itself is stored: failing the beat here
	// would make the agent resend drop counts the row above already added.
	// A lost delta costs a summary; the records are in the archive.
	if len(hb.Health.ActivityCounts) > 0 {
		rows := hb.Health.ActivityCounts
		if len(rows) > maxActivityCountRows {
			rows = rows[:maxActivityCountRows]
		}
		if err := s.db.AddDeviceActivityCounts(r.Context(), device.TenantID, device.DeviceID, rows); err != nil {
			s.log.Warn("could not record activity counts", "err", err, "device_id", device.DeviceID)
		}
	}

	// Machine facts (gaps-p7): absent from older agents, which leaves what
	// is stored as it was. Not fatal: the heartbeat's own job is done.
	if hb.Facts != nil {
		if err := s.db.UpsertDeviceFacts(r.Context(), device.TenantID, device.DeviceID,
			deviceFactsIn(*hb.Facts), now); err != nil {
			s.log.Warn("could not record device facts", "err", err, "device_id", device.DeviceID)
		}
	}

	// Counted after the row is written, so the series and the column cannot
	// disagree about how much was lost. No device label -- see the metrics
	// package -- so this answers "is the fleet losing data", and the console's
	// device list answers "which endpoints".
	if dropped := max(0, hb.Health.EventsDropped); dropped > 0 {
		s.reg.Counter(metrics.EventsDropped,
			"Events discarded by endpoints because their spool was full.",
			nil, float64(dropped))
	}
	// The record behind the count (0470): why, how important and when. Not
	// fatal: the count above is already stored, and the agent keeps the
	// report only until this answer reaches it.
	if d := hb.Health.Drops; d != nil && d.Count > 0 {
		if err := s.db.RecordEventDrops(r.Context(), device.TenantID, device.DeviceID, now,
			store.EventDropFrom(d.Count, d.ByReason, d.ByPriority, d.OldestAt, d.NewestAt, d.Since)); err != nil {
			s.log.Warn("could not record the device's dropped-events report", "err", err, "device_id", device.DeviceID)
		}
	}

	// The kill switch rides on the heartbeat because that is the one exchange
	// that still happens when policy distribution is the thing that has gone
	// wrong (ADR-0004 §4). A failure to read it is deliberately not fatal: the
	// agent keeps its current stance rather than having enforcement flap on a
	// database blip.
	response := heartbeatResponse{
		ServerTime:       now,
		RenewCertificate: shouldRenew(device, now),
		CertNotAfter:     device.CertNotAfter,
		HeartbeatSeconds: s.heartbeatSeconds(),
	}
	if on, err := s.db.IsNetworkObserver(r.Context(), device.TenantID, device.DeviceID); err == nil {
		response.NetworkObserver = on
	}
	if state, err := s.db.Enforcement(r.Context(), device.TenantID); err == nil {
		response.EnforcementDisabled = state.Disabled
		response.EnforcementReason = state.Reason
	} else {
		response.EnforcementUnknown = true
		s.log.Warn("could not read the enforcement switch", "err", err)
	}
	response.AgentUpdate = s.agentUpdateFor(r.Context(), device, hb)
	response.UpdateRequired = s.updateRequired(r.Context(), device.TenantID, hb.AgentVersion)
	s.answerTamper(r.Context(), device, hb, &response)

	writeJSON(w, http.StatusOK, response)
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

// browserInstall carries what the agent found set up for the browser
// extension into the store, nil when it reported nothing. Bounded, since it is
// stored as sent: a browser list longer than any real machine has is cut.
func browserInstall(b *protocol.BrowserInstall) *store.BrowserInstall {
	if b == nil {
		return nil
	}
	clip := func(xs []string) []string {
		var out []string
		for _, x := range xs {
			if len(out) == 8 {
				break
			}
			if len(x) <= 32 {
				out = append(out, x)
			}
		}
		return out
	}
	managed := b.Managed
	if managed != "yes" && managed != "no" {
		managed = ""
	}
	return &store.BrowserInstall{Policy: clip(b.Policy), NativeHost: clip(b.NativeHost),
		Managed: managed, UserScope: b.UserScope}
}
