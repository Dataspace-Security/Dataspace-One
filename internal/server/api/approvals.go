package api

import (
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// handleListApprovals returns the tenant's queue of undecided remote-approval
// requests -- what an operator triages. Gated on approval.decide: an auditor
// may read what already happened, not act on a device's pending request.
// (The built-in matrix admits exactly the roles the old investigatorOr403
// admitted: owner, admin, analyst -- see internal/server/rbac.)
func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}

	approvals, err := s.db.ListPendingApprovals(r.Context(), p.TenantID, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": s.approvalRows(r, approvals)})
}

// handleListDecidedApprovals returns resolved requests, most recently
// decided first -- what DecideApprovalRequest wrote becomes unreachable the
// moment a request leaves handleListApprovals' pending queue, and this is
// the only way to read the decision, who made it, and their own note back.
// Readable by any role, unlike the pending queue: this is history and
// justification, not an actionable queue, the same distinction
// handleListIncidentNotes already draws ("an auditor's whole job is reading
// these") against the incident.triage action-only gate on assigning or
// resolving an incident. Reviewing whether approvals were decided soundly is
// exactly an auditor's job, and the approval.decide gate's exclusion of the
// auditor is about acting -- deciding, querying a live device -- not reading
// what already happened, which this endpoint only ever does.
func (s *Server) handleListDecidedApprovals(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	approvals, err := s.db.ListDecidedApprovals(r.Context(), tenantID, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": s.approvalRows(r, approvals)})
}

type decideApprovalRequest struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note,omitempty"`
}

// handleDecideApproval records an operator's decision on one request. The
// agent's own status poll is what turns this into an enforcement outcome on
// the endpoint; this call only ever writes the decision down.
func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed approval id")
		return
	}

	var req decideApprovalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	err = s.db.DecideApprovalRequest(r.Context(), p.TenantID, id, req.Approve, p.UserID, req.Note)
	switch {
	case err == nil:
		// fall through to the response below
	case errors.Is(err, store.ErrApprovalNotFound):
		writeError(w, r, http.StatusNotFound, "approval request not found or already decided")
		return
	default:
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "approval.decide", "approval_request", id.String(), map[string]any{
		"approve": req.Approve,
	})

	status := "denied"
	if req.Approve {
		status = "approved"
	}

	notice := map[string]any{
		"approval_id": id.String(), "status": status, "decided_by": p.Email,
		"link": s.webhooks.Link("/approvals"),
	}
	if a, err := s.db.GetApprovalRequest(r.Context(), p.TenantID, id); err == nil {
		notice["device_id"], notice["channel"], notice["actor_user"] = a.DeviceID.String(), a.Channel, a.ActorUser
	}
	s.webhooks.Emit(r.Context(), p.TenantID, webhooks.EventApprovalDecided, notice)

	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "status": status})
}
