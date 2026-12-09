package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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
	if err == nil {
		// The requester's own notes, read beside the reason (selfservice.go).
		err = s.db.AttachRequestDetails(r.Context(), p.TenantID, approvals)
	}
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
	if err == nil {
		err = s.db.AttachRequestDetails(r.Context(), tenantID, approvals)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i := range approvals {
		// A withdrawn request's "decider" is the person who asked: naming
		// them here would undo the pseudonym approvalRows puts on actor_user.
		if approvals[i].Status == store.ApprovalWithdrawn {
			approvals[i].DecidedBy, approvals[i].DecidedByEmail = nil, ""
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": s.approvalRows(r, approvals)})
}

type decideApprovalRequest struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note,omitempty"`
	// Duration and Narrow apply to approving an exception request: the time
	// box to grant (empty for what was asked; shorter is fine, longer is
	// refused) and whether to limit it to the destination asked about
	// (default true).
	Duration string `json:"duration,omitempty"`
	Narrow   *bool  `json:"narrow,omitempty"`
	// Once approves an exception request as a single-use grant: one
	// matching operation within a day, or within the time box asked for
	// when that is shorter (gaps-p3, GA11). Duration is then ignored.
	Once bool `json:"once,omitempty"`
}

// handleDecideApproval records an operator's decision on one request.
//
// For an approve verdict's request, the agent's own status poll is what
// turns this into an enforcement outcome on the endpoint; this call only
// writes the decision down. Approving an exception request also grants the
// exception -- time-boxed, scoped to that device and person, for that
// policy -- which the device fetches signed (exception_grants.go).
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

	if len(req.Note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "note is too long")
		return
	}
	// The workspace's request settings may narrow which roles decide.
	if s.deciderRefused(w, r, p) {
		return
	}

	// The approval engine (PRD 17): under a workspace policy that asks for
	// more than one approval for this request type (DLP exception, USB
	// access, sensitive data transfer), this decision may be one of several.
	// Short of the end it is recorded and the request stays pending; at the
	// end -- always, under the default policy -- the decision below applies
	// as it always has, and the engine row is closed after it.
	useFlow := s.flow != nil
	if useFlow && p.ServiceAccountTokenID != uuid.Nil {
		// This page has always taken a decision from an API token holding
		// approval.decide, and under the default rule it still does. A
		// policy with stages of its own is decided by people.
		def, err := s.flow.EndpointDefaultRule(r.Context(), p.TenantID, id)
		if errors.Is(err, approvalflow.ErrNotPending) {
			// Already decided: the store answers that below, as before.
			def, err = true, nil
		}
		switch {
		case errors.Is(err, store.ErrApprovalNotFound):
			writeError(w, r, http.StatusNotFound, "approval request not found or already decided")
			return
		case err != nil:
			s.fail(w, r, err)
			return
		case !def:
			s.flowError(w, r, approvalflow.ErrMachine)
			return
		}
		useFlow = false
	}
	if useFlow {
		o, err := s.flow.EndpointAdvance(r.Context(), p.TenantID, id, p.UserID, req.Approve, req.Note)
		switch {
		case err == nil:
		case errors.Is(err, approvalflow.ErrNotPending):
			writeError(w, r, http.StatusNotFound, "approval request not found or already decided")
			return
		default:
			s.flowError(w, r, err)
			return
		}
		if !o.Final {
			s.flow.Announce(r.Context(), o)
			writeJSON(w, r, http.StatusAccepted, map[string]any{
				"id": id, "status": "pending", "stage": o.Request.CurrentStage + 1, "stages": o.Stages,
				"message": "Your approval is recorded. The request now waits for the next approver or stage in this workspace's approval policy.",
			})
			return
		}
	}

	detail := map[string]any{"approve": req.Approve}
	grant, outcome := s.approveException(w, r, p, id, req, detail)
	if outcome == exceptionRefused {
		return // approveException has answered
	}
	if outcome == notAnException {
		// The decision and its audit row commit in one transaction: a lost
		// audit insert must not leave a decided request with no record of
		// who decided it.
		err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			if err := s.db.DecideApprovalRequestTx(ctx, tx, p.TenantID, id, req.Approve, p.UserID, req.Note); err != nil {
				return err
			}
			return s.auditInTx(ctx, tx, p, "approval.decide", "approval_request", id.String(), detail)
		})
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
	} else {
		// ExceptionGranted: the grant was committed atomically by
		// ApproveException (decision and grant in one transaction); this
		// records it. The change itself cannot be orphaned from its grant.
		s.auditOn(r, p, "approval.decide", "approval_request", id.String(), detail)
	}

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

	if useFlow {
		if o, err := s.flow.SourceFinish(r.Context(), p.TenantID, store.FlowSourceEndpoint, id, p.UserID, req.Approve, req.Note); err != nil {
			// The decision itself has committed; the sweep closes the
			// engine row from the request's status if this write failed.
			s.log.Warn("approval engine: could not close endpoint request", "request", id, "err", err)
		} else {
			s.flow.Announce(r.Context(), o)
		}
	}

	out := map[string]any{"id": id, "status": status}
	if grant != nil {
		out["exception"] = showGrant(s.peopleView(r), *grant)
	}
	writeJSON(w, r, http.StatusOK, out)
}
