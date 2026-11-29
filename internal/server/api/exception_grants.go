package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Approved exceptions: what approving an exception request grants, the list
// of those in force with "Revoke", and offline codes for a device that
// cannot reach the server (internal/server/exceptions).
//
// Who may do what:
//
//   - reading the exceptions in force: every role, like the decided history
//     on the same page -- an auditor's job is reading who was let past what;
//   - approving, revoking and issuing an offline code: approval.decide, the
//     permission that already decides exception requests. A code is the same
//     decision made over the phone for a device that cannot ask, and for a
//     week, like approving one for a week, it also asks for step-up.
//
// Every one is audited. An offline code never is, nor logged: the audit row
// says one was issued, for which device and policy, by whom, until when.

// approveOutcome is what approveException did with a decision.
type approveOutcome int

const (
	// notAnException: the request is an approve verdict's, or this is a
	// decline; the caller records the decision as before.
	notAnException approveOutcome = iota
	// exceptionGranted: decided and granted; detail says what.
	exceptionGranted
	// exceptionRefused: an error has been written to w.
	exceptionRefused
)

// approveException handles approving an exception request: the decision and
// the grant in one transaction. detail is filled in for the audit row.
func (s *Server) approveException(w http.ResponseWriter, r *http.Request, p tenancy.Principal,
	id uuid.UUID, req decideApprovalRequest, detail map[string]any) (*store.ExceptionGrant, approveOutcome) {
	if !req.Approve {
		return nil, notAnException
	}
	a, err := s.db.GetApprovalRequest(r.Context(), p.TenantID, id)
	if err != nil || a.Kind != store.ApprovalKindException {
		// A missing request is reported by the ordinary path below.
		return nil, notAnException
	}
	if req.Duration != "" && !protocol.ValidExceptionDuration(req.Duration) {
		writeError(w, r, http.StatusBadRequest, "duration must be 1h, 1d or 1w")
		return nil, exceptionRefused
	}
	// An exception for longer than a day -- a week, of the three time boxes
	// -- is a step-up action: a week of a control switched off for one
	// person is the longest hole this console can open with one click.
	granting := req.Duration
	if granting == "" {
		granting = a.Duration
	}
	if !req.Once && granting == protocol.ExceptionDurationWeek && !s.requireStepUp(w, r, p, "exception.approve_long") {
		return nil, exceptionRefused
	}
	narrow := req.Narrow == nil || *req.Narrow
	decided, g, err := s.db.ApproveException(r.Context(), p.TenantID, store.ApproveExceptionInput{
		ApprovalID: id, DecidedBy: p.UserID, Note: req.Note, Duration: req.Duration, Narrow: narrow,
		Once: req.Once,
	}, time.Now().UTC())
	switch {
	case err == nil:
	case errors.Is(err, store.ErrApprovalNotFound):
		writeError(w, r, http.StatusNotFound, "approval request not found or already decided")
		return nil, exceptionRefused
	case errors.Is(err, store.ErrExceptionLonger):
		writeError(w, r, http.StatusBadRequest,
			"an exception can be granted for as long as was asked or shorter, never longer")
		return nil, exceptionRefused
	default:
		s.fail(w, r, err)
		return nil, exceptionRefused
	}
	detail["kind"] = store.ApprovalKindException
	detail["requested_duration"] = decided.Duration
	detail["granted_duration"] = decided.GrantedDuration
	if decided.GrantedOnce {
		detail["once"] = true
	}
	if g != nil {
		detail["exception_id"] = g.ID.String()
		detail["device_id"] = g.DeviceID.String()
		detail["policy_id"] = g.PolicyID.String()
		detail["expires_at"] = g.ExpiresAt
		detail["narrowed_to_destination"] = g.Destination != ""
		detail["scoped_to_user"] = g.ActorUser != ""
	}
	return g, exceptionGranted
}

// handleListExceptions returns the exceptions in force, soonest to end first.
// ?all=1 returns recent ones whatever their state, revoked and expired
// included, newest first.
func (s *Server) handleListExceptions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	all := r.URL.Query().Get("all") == "1"
	grants, err := s.db.ListExceptionGrants(r.Context(), tenantID, !all, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if grants == nil {
		grants = []store.ExceptionGrant{}
	}
	view := s.peopleView(r)
	for i := range grants {
		grants[i] = showGrant(view, grants[i])
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"exceptions": grants, "now": time.Now().UTC()})
}

// showGrant is an exception grant as the caller is shown it: the user it
// covers follows the pseudonym rule every list follows (peopleView).
func showGrant(view people.View, g store.ExceptionGrant) store.ExceptionGrant {
	g.ActorUser, _ = view.User(g.ActorUser, false)
	return g
}

type revokeExceptionRequest struct {
	Note string `json:"note,omitempty"`
}

// handleRevokeException ends an exception early. The device stops honouring
// it when it next fetches its exceptions document -- within a couple of
// minutes while it is online; an offline device keeps it until it is back or
// until it expires, whichever is first.
func (s *Server) handleRevokeException(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed exception id")
		return
	}
	var req revokeExceptionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "note is too long")
		return
	}
	g, err := s.db.RevokeExceptionGrant(r.Context(), p.TenantID, id, p.UserID, req.Note)
	if errors.Is(err, store.ErrExceptionGrantNotFound) {
		writeError(w, r, http.StatusNotFound, "no exception by that id is in force")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{
		"device_id": g.DeviceID.String(), "policy_id": g.PolicyID.String(), "source": g.Source,
		"expires_at": g.ExpiresAt, "note": req.Note,
	}
	if g.ApprovalID != nil {
		detail["approval_id"] = g.ApprovalID.String()
	}
	s.auditOn(r, p, "exception.revoke", "exception", g.ID.String(), detail)
	writeJSON(w, r, http.StatusOK, showGrant(s.peopleView(r), g))
}

type exceptionCodeRequest struct {
	PolicyID string `json:"policy_id"`
	Duration string `json:"duration"`
	Reason   string `json:"reason"`
}

// handleExceptionCode issues an offline one-time code for one device, policy
// and time box. The code is in the response and nowhere else.
func (s *Server) handleExceptionCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var req exceptionCodeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	policyID, err := uuid.Parse(req.PolicyID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "choose a policy")
		return
	}
	if !protocol.ValidExceptionDuration(req.Duration) {
		writeError(w, r, http.StatusBadRequest, "duration must be 1h, 1d or 1w")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is required, up to 500 characters")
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
	if retired != nil {
		writeError(w, r, http.StatusConflict, "this device is retired")
		return
	}
	if !s.exceptions.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "offline codes need a key encryption key on this deployment")
		return
	}
	// A code is the same decision as approving an exception, made over the
	// phone, so it is held to the same bar (approveException): longer than a
	// day -- a week -- is a step-up action. Asked before the code is drawn,
	// so a refusal leaves no grant behind.
	if req.Duration == protocol.ExceptionDurationWeek && !s.requireStepUp(w, r, p, "exception.code_long") {
		return
	}
	code, err := s.exceptions.GenerateCode(r.Context(), p.TenantID, deviceID, policyID, p.UserID, req.Duration)
	switch {
	case err == nil:
	case errors.Is(err, exceptions.ErrUnknownPolicy):
		writeError(w, r, http.StatusNotFound, "no such policy")
		return
	default:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "exception.code.generate", "device", deviceID.String(), map[string]any{
		"hostname": hostname, "policy_id": policyID.String(), "policy_name": code.PolicyName,
		"duration": code.Duration, "expires_at": code.ExpiresAt, "exception_id": code.GrantID.String(),
		"reason": req.Reason,
	})
	writeJSON(w, r, http.StatusOK, code)
}
