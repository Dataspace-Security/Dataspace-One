package api

import (
	"errors"
	"net/http"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// handleListApprovals returns the tenant's queue of undecided remote-approval
// requests -- what an operator triages. Gated the same as the live device
// query: an auditor may read what already happened, not act on a device's
// pending request.
func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}

	approvals, err := s.db.ListPendingApprovals(r.Context(), p.TenantID, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": approvals})
}

type decideApprovalRequest struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note,omitempty"`
}

// handleDecideApproval records an operator's decision on one request. The
// agent's own status poll is what turns this into an enforcement outcome on
// the endpoint; this call only ever writes the decision down.
func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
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
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "status": status})
}
