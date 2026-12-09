package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Monitoring-scope exclusions (PRD 38): folders, sites and weekly windows
// the workspace's agents must not watch at all.
//
//	GET /api/v1/privacy/monitoring-exclusions   any member
//	PUT /api/v1/privacy/monitoring-exclusions   policy publishers (owner, admin)
//
// A change is audited with the whole list before and after -- an exclusion
// is a hole in data protection the workspace chose, and the log is where a
// reviewer finds out who chose it -- and republishes the agent bundle, which
// is what carries the list to devices, signed.

type monitoringExclusionsBody struct {
	policy.MonitoringScope
	// BundlePublished says the change went out in a new bundle; false means
	// it reaches devices with the next publish.
	BundlePublished *bool `json:"bundle_published,omitempty"`
}

func (s *Server) handleGetMonitoringExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	scope, err := s.db.MonitoringExclusions(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, monitoringExclusionsBody{MonitoringScope: scope})
}

func (s *Server) handlePutMonitoringExclusions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req policy.MonitoringScope
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	scope, err := req.Normalise()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	before, err := s.db.MonitoringExclusions(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	if err := s.db.SetMonitoringExclusions(r.Context(), p.TenantID, scope, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	published := s.republishAgentBundle(r.Context(), p.TenantID, p.UserID)
	s.auditOn(r, p, "privacy.monitoring_exclusions", "tenant", p.TenantID.String(), map[string]any{
		"from": before, "to": scope, "bundle_published": published,
	})
	writeJSON(w, r, http.StatusOK, monitoringExclusionsBody{MonitoringScope: scope, BundlePublished: &published})
}
