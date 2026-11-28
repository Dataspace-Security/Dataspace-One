package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Security controls: tamper protection, the per-device uninstall code, and
// the switch that rotates every agent secret (internal/server/tamper).
//
// Who may do what:
//
//   - reading the settings and the rotation progress: administrators and
//     auditors, like the audit log;
//   - switching tamper protection, revealing a device's uninstall code and
//     acknowledging tamper reports: enforcement.kill_switch. Each of them
//     either takes protection off a machine or decides that a warning about
//     one has been dealt with, which is the same weight as the kill switch,
//     and no closer permission exists. Switching protection off and the
//     reveal are step-up acts, and a service-account token reaches them only
//     as an owner-role token carrying protection:disable
//     (requireProtectionStepUp) -- never as an admin-role one;
//   - rotating every agent secret: the owner alone, and behind a second person
//     when the workspace puts agent.secrets.rotate behind two-person approval.
//
// Every one of them is audited; the code itself never is, nor logged.

// setupTamper wires the tamper service: the one main.go passes, or one built
// from the sealer and signing keys this server already has.
func (s *Server) setupTamper(t *tamper.Service) {
	s.tamper = t
	if s.tamper == nil && s.sealer != nil && s.bundles != nil {
		s.tamper = tamper.New(s.db, s.sealer, s.bundles, s.notify, s.log)
	}
	s.changes.Register(store.ChangeActionAgentSecretsRotate, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var rp rotateParams
			if err := json.Unmarshal(raw, &rp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			if !s.tamper.Ready() {
				return errors.New("agent secrets cannot be rotated: no key encryption key is configured")
			}
			sec, err := s.tamper.RotateTx(ctx, tx, a.TenantID, &a.RequestedBy)
			if err != nil {
				return err
			}
			return s.txAudit(ctx, tx, approver, "agent.secrets.rotate", "tenant", a.TenantID.String(), map[string]any{
				"code_generation": sec.CodeGeneration, "settings_version": sec.Version,
				"rotated_at": sec.SecretsRotatedAt, "change_approval": a.ID.String(),
				"requested_by": a.RequestedByEmail,
			})
		},
	})
}

func (s *Server) tamperRoutes() {
	s.mux.Handle("GET /api/v1/security/agent", s.authenticated(s.handleGetAgentSecurity))
	s.mux.Handle("PUT /api/v1/security/agent", s.authenticated(s.handleSetAgentSecurity))
	s.mux.Handle("POST /api/v1/security/agent/rotate", s.authenticated(s.handleRotateAgentSecrets))
	s.mux.Handle("GET /api/v1/security/tamper", s.authenticated(s.handleTamperSummary))
	s.mux.Handle("POST /api/v1/security/tamper/acknowledge", s.authenticated(s.handleAcknowledgeTamper))
	s.mux.Handle("GET /api/v1/devices/{id}/tamper", s.authenticated(s.handleDeviceTamper))
	s.mux.Handle("POST /api/v1/devices/{id}/uninstall-code", s.authenticated(s.handleRevealUninstallCode))
}

type rotateParams struct{}

// agentSecurityResponse is the Security controls page.
type agentSecurityResponse struct {
	store.AgentSecurity
	Progress store.RotationProgress `json:"progress"`
	// ApprovalMode is how a rotation is applied: "direct" or "two_person".
	ApprovalMode string `json:"approval_mode"`
	// Available is false on a deployment with no key encryption key, where
	// nothing here can be signed or derived.
	Available bool `json:"available"`
}

func (s *Server) agentSecurity(ctx context.Context, tenantID uuid.UUID) (agentSecurityResponse, error) {
	sec, err := s.db.GetAgentSecurity(ctx, tenantID)
	if err != nil {
		return agentSecurityResponse{}, err
	}
	progress, err := s.db.AgentRotationProgressFor(ctx, tenantID)
	if err != nil {
		return agentSecurityResponse{}, err
	}
	mode, err := s.db.ChangeApprovalMode(ctx, tenantID, store.ChangeActionAgentSecretsRotate)
	if err != nil {
		return agentSecurityResponse{}, err
	}
	return agentSecurityResponse{AgentSecurity: sec, Progress: progress, ApprovalMode: mode,
		Available: s.tamper.Ready()}, nil
}

func (s *Server) handleGetAgentSecurity(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	out, err := s.agentSecurity(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

type setAgentSecurityRequest struct {
	TamperProtection *bool `json:"tamper_protection"`
}

func (s *Server) handleSetAgentSecurity(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.EnforcementKillSw)
	if !ok {
		return
	}
	var req setAgentSecurityRequest
	if err := decodeJSON(w, r, &req); err != nil || req.TamperProtection == nil {
		writeError(w, r, http.StatusBadRequest, "tamper_protection is required")
		return
	}
	if !s.tamper.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "tamper protection needs a key encryption key on this deployment")
		return
	}
	// Turning it off is a step-up action; turning it on never waits.
	if !*req.TamperProtection && !s.requireProtectionStepUp(w, r, p, "agent.tamper_protection_off") {
		return
	}
	before, err := s.db.GetAgentSecurity(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uid := p.UserID
	after, err := s.tamper.SetTamperProtection(r.Context(), p.TenantID, *req.TamperProtection, &uid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "agent.tamper_protection", "tenant", p.TenantID.String(), map[string]any{
		"from": before.TamperProtection, "to": after.TamperProtection,
		"settings_version": after.Version, "first_configured": !before.Configured,
	})
	out, err := s.agentSecurity(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

type rotateRequest struct {
	Reason string `json:"reason"`
}

// handleRotateAgentSecrets is the rotate-everything switch. Owner only.
func (s *Server) handleRotateAgentSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var req rotateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if !s.tamper.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "rotating agent secrets needs a key encryption key on this deployment")
		return
	}
	if !s.requireStepUp(w, r, p, "agent.secrets.rotate") {
		return
	}
	if s.gateChange(w, r, p, store.ChangeActionAgentSecretsRotate, rotateParams{}, req.Reason) {
		return
	}
	uid := p.UserID
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		sec, err := s.tamper.RotateTx(ctx, tx, p.TenantID, &uid)
		if err != nil {
			return err
		}
		return s.txAudit(ctx, tx, p, "agent.secrets.rotate", "tenant", p.TenantID.String(), map[string]any{
			"code_generation": sec.CodeGeneration, "settings_version": sec.Version,
			"rotated_at": sec.SecretsRotatedAt, "reason": req.Reason,
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.agentSecurity(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

type revealRequest struct {
	Reason string `json:"reason"`
}

// handleRevealUninstallCode shows one device's current uninstall code. A
// reason is required and audited with the generation shown; the code is not.
// Retired devices are included on purpose: a retired machine can no longer
// reach the server to be told protection is off, so its code is the only way
// to remove the agent from it.
func (s *Server) handleRevealUninstallCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.EnforcementKillSw)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var req revealRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is required, up to 500 characters")
		return
	}
	if !s.requireProtectionStepUp(w, r, p, "device.uninstall_code_reveal") {
		return
	}
	retired, hostname, err := s.db.DeviceRetiredAt(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.tamper.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "uninstall codes need a key encryption key on this deployment")
		return
	}
	out, err := s.tamper.RevealCode(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, tamper.ErrNotConfigured) {
		writeError(w, r, http.StatusConflict, "turn on tamper protection in Security controls first; until then this device needs no code")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device.uninstall_code.reveal", "device", deviceID.String(), map[string]any{
		"reason": req.Reason, "hostname": hostname, "generation": out.Generation,
		"device_retired": retired != nil,
	})
	writeJSON(w, r, http.StatusOK, out)
}

// deviceTamperResponse is the tamper section of the device page.
type deviceTamperResponse struct {
	TamperProtection  bool                   `json:"tamper_protection"`
	CurrentGeneration int                    `json:"current_generation"`
	Reported          bool                   `json:"reported"`
	State             store.DeviceAgentState `json:"state"`
	Reports           []store.TamperReport   `json:"reports"`
}

// Tamper state is read by the roles that act on or audit it -- owner,
// admin, auditor -- the same as GET /api/v1/security/agent and the Security
// controls page. An analyst does not need to know which machines have had
// their protection attacked, nor when a code was last used on them.
func (s *Server) handleDeviceTamper(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if _, _, err := s.db.DeviceRetiredAt(r.Context(), tenantID, deviceID); errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	sec, err := s.db.GetAgentSecurity(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	state, reported, err := s.db.DeviceAgentStateFor(r.Context(), tenantID, deviceID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reports, err := s.db.ListTamperReports(r.Context(), tenantID, &deviceID, false, 20)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if reports == nil {
		reports = []store.TamperReport{}
	}
	writeJSON(w, r, http.StatusOK, deviceTamperResponse{
		TamperProtection: sec.TamperProtection, CurrentGeneration: sec.CodeGeneration,
		Reported: reported, State: state, Reports: reports,
	})
}

func (s *Server) handleTamperSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	sum, err := s.db.TamperSummaryFor(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if sum.Recent == nil {
		sum.Recent = []store.TamperReport{}
	}
	writeJSON(w, r, http.StatusOK, sum)
}

type acknowledgeRequest struct {
	DeviceID *uuid.UUID `json:"device_id"`
}

func (s *Server) handleAcknowledgeTamper(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.EnforcementKillSw)
	if !ok {
		return
	}
	var req acknowledgeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	n, err := s.db.AcknowledgeTamperReports(r.Context(), p.TenantID, req.DeviceID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	target := "all"
	if req.DeviceID != nil {
		target = req.DeviceID.String()
	}
	s.auditOn(r, p, "device.tamper.acknowledge", "device", target, map[string]any{"acknowledged": n})
	writeJSON(w, r, http.StatusOK, map[string]any{"acknowledged": n})
}
