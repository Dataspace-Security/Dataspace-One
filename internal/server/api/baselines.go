package api

import (
	"errors"
	"github.com/dataspace-security/dssone/internal/server/flags"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Configuration baselines (PRD 7.20; internal/baseline, store/baselines.go).
//
// Reads are open to anyone in the workspace. Editing a baseline and
// approving a remediation need baseline.manage. An approval reaches the
// named devices in their signed ops document; nothing runs on a device
// without one. Baselines are configuration, not patches (Rule 12): none of
// this appears under Patches.

func (s *Server) baselineRoutes() {
	s.mux.Handle("GET /api/v1/baselines/catalog", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleBaselineCatalog)))
	s.mux.Handle("GET /api/v1/baselines", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleListBaselines)))
	s.mux.Handle("POST /api/v1/baselines", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleCreateBaseline)))
	s.mux.Handle("PUT /api/v1/baselines/{id}", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleUpdateBaseline)))
	s.mux.Handle("DELETE /api/v1/baselines/{id}", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleDeleteBaseline)))
	s.mux.Handle("GET /api/v1/baselines/compliance", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleBaselineCompliance)))
	s.mux.Handle("GET /api/v1/baselines/drift", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleBaselineDrift)))
	s.mux.Handle("GET /api/v1/baselines/remediations", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleListRemediations)))
	s.mux.Handle("POST /api/v1/baselines/remediations", s.authenticated(s.flagged(flags.ConfigBaselines, s.handleApproveRemediation)))
}

func (s *Server) baselineFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrBaselineInvalid):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), store.ErrBaselineInvalid.Error()+": "))
	case errors.Is(err, store.ErrBaselineNotFound):
		writeError(w, r, http.StatusNotFound, "baseline not found")
	default:
		s.log.Error("baselines", "err", err)
		writeError(w, r, http.StatusInternalServerError, "internal error")
	}
}

func (s *Server) handleBaselineCatalog(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.readerTenant(w, r); !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"checks": baseline.Catalog()})
}

func (s *Server) handleListBaselines(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	bs, err := s.db.ListBaselines(r.Context(), tenantID)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"baselines": bs})
}

func (s *Server) handleCreateBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.BaselineManage)
	if !ok {
		return
	}
	var in store.BaselineInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	b, err := s.db.CreateBaseline(r.Context(), p.TenantID, p.Email, in)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	s.auditOn(r, p, "baseline.created", "baseline", b.ID.String(), map[string]any{
		"name": b.Name, "os": b.OS, "rules": b.Rules, "builtin": b.Builtin, "device_group_id": b.DeviceGroupID})
	writeJSON(w, r, http.StatusCreated, b)
}

func (s *Server) handleUpdateBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.BaselineManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var in store.BaselineInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	b, err := s.db.UpdateBaseline(r.Context(), p.TenantID, id, in)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	s.auditOn(r, p, "baseline.updated", "baseline", b.ID.String(), map[string]any{
		"name": b.Name, "rules": b.Rules, "enabled": b.Enabled, "device_group_id": b.DeviceGroupID})
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handleDeleteBaseline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.BaselineManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.db.DeleteBaseline(r.Context(), p.TenantID, id); err != nil {
		s.baselineFail(w, r, err)
		return
	}
	s.auditOn(r, p, "baseline.deleted", "baseline", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBaselineCompliance(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	c, err := s.db.BaselineComplianceView(r.Context(), tenantID)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, c)
}

func (s *Server) handleBaselineDrift(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	d, err := s.db.ListBaselineDrift(r.Context(), tenantID, 200)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"drift": d})
}

func (s *Server) handleListRemediations(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	rs, err := s.db.ListRemediations(r.Context(), tenantID, 200)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"remediations": rs})
}

// approveRemediationRequest is an administrator's approval.
type approveRemediationRequest struct {
	RuleID    string      `json:"rule_id"`
	Action    string      `json:"action"`
	DeviceIDs []uuid.UUID `json:"device_ids"`
	Reason    string      `json:"reason"`
	Value     int         `json:"value,omitempty"`
}

// handleApproveRemediation records the approval; each named device applies
// it when its next ops document arrives, and reports back.
func (s *Server) handleApproveRemediation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.BaselineManage)
	if !ok {
		return
	}
	var in approveRemediationRequest
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rs, err := s.db.ApproveRemediation(r.Context(), p.TenantID, p.Email, in.RuleID, in.Action, in.Reason, in.DeviceIDs, in.Value)
	if err != nil {
		s.baselineFail(w, r, err)
		return
	}
	for _, rem := range rs {
		s.auditOn(r, p, "baseline.remediation_approved", "device", rem.DeviceID.String(), map[string]any{
			"remediation_id": rem.ID.String(), "rule_id": rem.RuleID, "action": rem.Action, "value": rem.Value,
			"reason": rem.Reason, "rolls_back": rem.RollsBack, "hostname": rem.Hostname})
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"remediations": rs})
}
