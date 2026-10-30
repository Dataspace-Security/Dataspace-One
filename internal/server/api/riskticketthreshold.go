package api

import (
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// riskTicketThresholdBody is both the request and response shape -- a
// single nullable field, so there is nothing a partial body could merge
// the way workingHoursRequest's four fields do. Sending it clears the
// setting the same way store.SetRiskTicketThreshold treats nil: opting a
// tenant out, not an oversight.
type riskTicketThresholdBody struct {
	Threshold *int `json:"threshold"`
}

// handleGetRiskTicketThreshold returns the tenant's risk-score
// auto-file-ticket threshold, or null if the tenant has not opted in.
//
// Not admin-gated, the same reasoning handleGetWorkingHours already gives:
// this is what the maintenance sweep's SOAR-playbooks risk-score trigger
// (docs/features/05-incident-response-risk.md) evaluates against, so an
// analyst or auditor asking "why did a ticket get filed for this incident"
// needs to see it, not just whoever can change it.
func (s *Server) handleGetRiskTicketThreshold(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	threshold, err := s.db.RiskTicketThreshold(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, riskTicketThresholdBody{Threshold: threshold})
}

// handleSetRiskTicketThreshold changes the tenant's risk-score
// auto-file-ticket threshold.
//
// Admin-only and audited, the same class of action as the ticketing
// destination flag it works alongside: a tenant-wide setting that changes
// which incidents automatically leave this system as a ticket, not a
// per-analyst preference. The range check duplicates
// store.SetRiskTicketThreshold's own, the same deliberate duplication
// handleSetWorkingHours already carries and explains: a caller who sends
// an out-of-range value sees 400 naming the reason, and anything
// SetRiskTicketThreshold still rejects past this point can only be the
// database refusing a well-formed write.
func (s *Server) handleSetRiskTicketThreshold(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req riskTicketThresholdBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.Threshold != nil && (*req.Threshold < 0 || *req.Threshold > 100) {
		writeError(w, r, http.StatusBadRequest, "threshold must be between 0 and 100")
		return
	}

	before, err := s.db.RiskTicketThreshold(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetRiskTicketThreshold(r.Context(), p.TenantID, req.Threshold); err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "risk_ticket_threshold.configure", "tenant", p.TenantID.String(), map[string]any{
		"from": before, "to": req.Threshold,
	})

	writeJSON(w, r, http.StatusOK, riskTicketThresholdBody{Threshold: req.Threshold})
}
