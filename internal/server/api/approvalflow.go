package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The approval workflow engine's HTTP surface (PRD Part D item 17).
//
//	GET    /api/v1/approval-policies              every request type's policy (saved or default)
//	PUT    /api/v1/approval-policies/{type}       save a new version (approval.configure, step-up)
//	DELETE /api/v1/approval-policies/{type}       back to the default (approval.configure, step-up)
//	GET    /api/v1/approval-inbox                 the unified inbox, with stage progress
//	GET    /api/v1/approval-inbox/{id}            one request with its history and versions
//	POST   /api/v1/approval-requests              file a native request
//	POST   /api/v1/approval-requests/{id}/decide  decide a native or automation request
//	POST   /api/v1/approval-requests/{id}/cancel  withdraw your own native request
//	POST   /api/v1/approval-requests/{id}/resubmit  file a new version of a rejected one
//	POST   /api/v1/approval-requests/{id}/emergency the emergency override (owner, step-up)
//	PUT    /api/v1/users/{id}/department          a member's department, for department approvers
//
// A request that came from a change or an endpoint is decided on its own
// page (the inbox links there): those handlers carry that flow's
// permission and step-up checks, and run the decision through the engine.

func (s *Server) approvalFlowRoutes() {
	s.mux.Handle("GET /api/v1/approval-policies", s.authenticated(s.handleListApprovalPolicies))
	s.mux.Handle("PUT /api/v1/approval-policies/{type}", s.authenticated(s.handlePutApprovalPolicy))
	s.mux.Handle("DELETE /api/v1/approval-policies/{type}", s.authenticated(s.handleDeleteApprovalPolicy))
	s.mux.Handle("GET /api/v1/approval-inbox", s.authenticated(s.handleApprovalInbox))
	s.mux.Handle("GET /api/v1/approval-inbox/{id}", s.authenticated(s.handleApprovalInboxItem))
	s.mux.Handle("POST /api/v1/approval-requests", s.authenticated(s.handleSubmitApproval))
	s.mux.Handle("POST /api/v1/approval-requests/{id}/decide", s.authenticated(s.handleDecideFlow))
	s.mux.Handle("POST /api/v1/approval-requests/{id}/cancel", s.authenticated(s.handleCancelFlow))
	s.mux.Handle("POST /api/v1/approval-requests/{id}/resubmit", s.authenticated(s.handleResubmitFlow))
	s.mux.Handle("POST /api/v1/approval-requests/{id}/emergency", s.authenticated(s.handleEmergencyFlow))
	s.mux.Handle("POST /api/v1/change-approvals/{id}/resubmit", s.authenticated(s.handleResubmitChange))
	s.mux.Handle("PUT /api/v1/users/{id}/department", s.authenticated(s.handleSetDepartment))
}

// flowError maps the engine's errors onto statuses.
func (s *Server) flowError(w http.ResponseWriter, r *http.Request, err error) {
	msg := func() string { return strings.TrimPrefix(err.Error(), "approvalflow: ") }
	switch {
	case errors.Is(err, store.ErrApprovalFlowNotFound), errors.Is(err, store.ErrApprovalNotFound),
		errors.Is(err, store.ErrChangeApprovalNotFound):
		writeError(w, r, http.StatusNotFound, "approval request not found")
	case errors.Is(err, approvalflow.ErrInvalidPolicy), errors.Is(err, approvalflow.ErrReasonRequired):
		writeError(w, r, http.StatusBadRequest, msg())
	case errors.Is(err, approvalflow.ErrMachine):
		writeErrorCode(w, r, http.StatusForbidden, "human_decision_required",
			"A request is approved or rejected by a person signed in to the console, never with an API token.", nil)
	case errors.Is(err, approvalflow.ErrSelfDecision), errors.Is(err, approvalflow.ErrExcluded),
		errors.Is(err, approvalflow.ErrEarlierStage), errors.Is(err, approvalflow.ErrNotEligible),
		errors.Is(err, approvalflow.ErrAlreadyApproved), errors.Is(err, approvalflow.ErrNotRequester):
		writeErrorCode(w, r, http.StatusForbidden, "cannot_decide", msg(), nil)
	case errors.Is(err, approvalflow.ErrNotPending), errors.Is(err, approvalflow.ErrExpired),
		errors.Is(err, approvalflow.ErrNotResubmittable), errors.Is(err, approvalflow.ErrNoEmergency),
		errors.Is(err, changeapproval.ErrNotResubmittable):
		writeError(w, r, http.StatusConflict, msg())
	case errors.Is(err, approvalflow.ErrWrongSource):
		writeErrorCode(w, r, http.StatusConflict, "decide_on_source", msg(), nil)
	default:
		s.fail(w, r, err)
	}
}

type approvalPolicyView struct {
	approvalflow.Policy
	Label string `json:"label"`
	// Native is whether a person can file this type from the inbox; the
	// others come from their own flows (and automation).
	Native bool `json:"native"`
}

func (s *Server) handleListApprovalPolicies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.changeReader(w, r)
	if !ok {
		return
	}
	pols, err := s.flow.Policies(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]approvalPolicyView, 0, len(pols))
	for _, pol := range pols {
		out = append(out, approvalPolicyView{Policy: pol, Label: approvalflow.TypeLabel(pol.RequestType),
			Native: pol.RequestType != approvalflow.TypeAutomationAction})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policies": out})
}

type putApprovalPolicyBody struct {
	Stages         []approvalflow.Stage `json:"stages"`
	AllowEmergency bool                 `json:"allow_emergency"`
	ExpiryHours    int                  `json:"expiry_hours"`
}

func (s *Server) handlePutApprovalPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	t := r.PathValue("type")
	if !approvalflow.ValidType(t) {
		writeError(w, r, http.StatusNotFound, "unknown request type")
		return
	}
	var body putApprovalPolicyBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	pol := approvalflow.Policy{RequestType: t, Stages: body.Stages, AllowEmergency: body.AllowEmergency, ExpiryHours: body.ExpiryHours}
	for i := range pol.Stages {
		pol.Stages[i].Name = strings.TrimSpace(pol.Stages[i].Name)
		for j := range pol.Stages[i].Approvers {
			pol.Stages[i].Approvers[j].Value = strings.TrimSpace(pol.Stages[i].Approvers[j].Value)
		}
	}
	if err := approvalflow.Validate(pol); err != nil {
		s.flowError(w, r, err)
		return
	}
	// Who decides what is a control: changing it owes the same fresh
	// second factor as the change-approval settings.
	if !s.requireStepUp(w, r, p, "approval_policy.update") {
		return
	}
	def, _ := json.Marshal(pol)
	uid := p.UserID
	version, err := s.db.PutApprovalPolicy(r.Context(), p.TenantID, t, def, p.UserID, store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "approval_policy.update",
		TargetType: "approval_policy", TargetID: t,
		Detail: mustMarshal(map[string]any{"request_type": t, "stages": len(pol.Stages),
			"allow_emergency": pol.AllowEmergency, "expiry_hours": pol.ExpiryHours, "definition": json.RawMessage(def),
			"step_up_reason": stepUpReason(r)}),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pol.Version = version
	writeJSON(w, r, http.StatusOK, approvalPolicyView{Policy: pol, Label: approvalflow.TypeLabel(t), Native: t != approvalflow.TypeAutomationAction})
}

func (s *Server) handleDeleteApprovalPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	t := r.PathValue("type")
	if !approvalflow.ValidType(t) {
		writeError(w, r, http.StatusNotFound, "unknown request type")
		return
	}
	if !s.requireStepUp(w, r, p, "approval_policy.reset") {
		return
	}
	uid := p.UserID
	if err := s.db.DeleteApprovalPolicy(r.Context(), p.TenantID, t, store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "approval_policy.reset",
		TargetType: "approval_policy", TargetID: t,
		Detail: mustMarshal(map[string]any{"request_type": t, "step_up_reason": stepUpReason(r)}),
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, approvalPolicyView{Policy: approvalflow.DefaultPolicy(t), Label: approvalflow.TypeLabel(t), Native: t != approvalflow.TypeAutomationAction})
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// inboxItem is one row of the unified inbox.
type inboxItem struct {
	approvalflow.View
	TypeLabel string `json:"type_label"`
	// DecideAt is where the request is decided: its own page for a change
	// or an endpoint request, the inbox for the rest.
	DecideAt string `json:"decide_at"`
}

func decideAt(r store.ApprovalFlowRequest) string {
	switch r.SourceKind {
	case store.FlowSourceChange:
		return "/change-approvals"
	case store.FlowSourceEndpoint:
		return "/requests"
	}
	return "/approval-inbox"
}

// handleApprovalInbox lists requests from every source with their stage
// progress. Readable by deciders, approval administrators and auditors
// (changeReader), and by anyone for the requests they filed.
func (s *Server) handleApprovalInbox(w http.ResponseWriter, r *http.Request) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", store.FlowPending, store.FlowApproved, store.FlowRejected, store.FlowCancelled,
		store.FlowExpired, store.FlowEmergencyApproved:
	default:
		writeError(w, r, http.StatusBadRequest, "unknown status")
		return
	}
	t := r.URL.Query().Get("type")
	if t != "" && !approvalflow.ValidType(t) {
		writeError(w, r, http.StatusBadRequest, "unknown request type")
		return
	}
	rows, err := s.db.ListApprovalFlows(r.Context(), p.principal.TenantID, status, t, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	mine := r.URL.Query().Get("mine") == "1" || !p.reader
	out := make([]inboxItem, 0, len(rows))
	for _, row := range rows {
		if mine && (row.RequestedBy == nil || *row.RequestedBy != p.principal.UserID) {
			continue
		}
		v, err := s.flow.Describe(r.Context(), p.principal.TenantID, row, p.principal.UserID, false)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out = append(out, inboxItem{View: v, TypeLabel: approvalflow.TypeLabel(row.RequestType), DecideAt: decideAt(row)})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requests": out})
}

func (s *Server) handleApprovalInboxItem(w http.ResponseWriter, r *http.Request) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	row, err := s.flow.Get(r.Context(), p.principal.TenantID, id)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	if !p.reader && (row.RequestedBy == nil || *row.RequestedBy != p.principal.UserID) {
		writeError(w, r, http.StatusNotFound, "approval request not found")
		return
	}
	v, err := s.flow.Describe(r.Context(), p.principal.TenantID, row, p.principal.UserID, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, inboxItem{View: v, TypeLabel: approvalflow.TypeLabel(row.RequestType), DecideAt: decideAt(row)})
}

// inboxCaller is a signed-in member and whether they may read everyone's
// requests (reader) or only their own.
type inboxCaller struct {
	principal tenancy.Principal
	reader    bool
}

// inboxReader admits any signed-in member: deciders, approval
// administrators and auditors read every request (changeReader's set);
// everyone else only the requests they filed themselves.
func (s *Server) inboxReader(w http.ResponseWriter, r *http.Request) (inboxCaller, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return inboxCaller{}, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return inboxCaller{}, false
	}
	p.ElevationGrantID = grant
	return inboxCaller{principal: p,
		reader: set.Has(rbac.ApprovalDecide) || set.Has(rbac.ApprovalConfigure) || set.Has(rbac.ExportRead)}, true
}

type submitApprovalBody struct {
	RequestType string         `json:"request_type"`
	Title       string         `json:"title"`
	Reason      string         `json:"reason"`
	Detail      map[string]any `json:"detail"`
}

// handleSubmitApproval files a native request. Any signed-in member may ask
// (asking is not acting); automation requests are filed by the engine only.
func (s *Server) handleSubmitApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	var body submitApprovalBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !approvalflow.ValidType(body.RequestType) || body.RequestType == approvalflow.TypeAutomationAction {
		writeError(w, r, http.StatusBadRequest, "unknown request type")
		return
	}
	if len(strings.TrimSpace(body.Title)) == 0 || len(body.Title) > 300 {
		writeError(w, r, http.StatusBadRequest, "a title of 1 to 300 characters is required")
		return
	}
	if len(body.Reason) > 2000 {
		writeError(w, r, http.StatusBadRequest, "the reason is too long")
		return
	}
	if raw, _ := json.Marshal(body.Detail); len(raw) > 16<<10 {
		writeError(w, r, http.StatusBadRequest, "the detail is too large")
		return
	}
	req, err := s.flow.Submit(r.Context(), p.principal, approvalflow.Open{
		RequestType: body.RequestType, Title: body.Title, Reason: body.Reason, Detail: body.Detail,
	})
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, req)
}

type decideFlowBody struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note"`
}

// handleDecideFlow decides a native or automation request: approval.decide,
// a person (never a token), and for an approval the ordinary step-up --
// the same bar approving a change sets.
func (s *Server) handleDecideFlow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	var body decideFlowBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(body.Note) > 2000 {
		writeError(w, r, http.StatusBadRequest, "the note is too long")
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		s.flowError(w, r, approvalflow.ErrMachine)
		return
	}
	if body.Approve && !s.requireStepUp(w, r, p, "approval.approve") {
		return
	}
	o, err := s.flow.Decide(r.Context(), p, id, body.Approve, body.Note)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	code := http.StatusOK
	if !o.Final {
		code = http.StatusAccepted
	}
	out := map[string]any{"request": o.Request, "final": o.Final, "stage_moved": o.StageMoved}
	// What the approval carried out (approval_actions.go), so the approver
	// sees it at once: done, or skipped or failed and why.
	if o.Final {
		if e, err := s.db.GetApprovalExecution(r.Context(), p.TenantID, store.ExecSourceApprovalFlow, o.Request.ID); err == nil {
			out["execution"] = e
		}
	}
	writeJSON(w, r, code, out)
}

func (s *Server) handleCancelFlow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	req, err := s.flow.Cancel(r.Context(), p.principal, id)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, req)
}

type resubmitBody struct {
	Reason string         `json:"reason"`
	Detail map[string]any `json:"detail"`
}

// handleResubmitFlow files the next version of a rejected, expired or
// cancelled native request; a change request is resubmitted through
// /change-approvals/{id}/resubmit, which this forwards to when the engine
// row came from one.
func (s *Server) handleResubmitFlow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	var body resubmitBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	row, err := s.flow.Get(r.Context(), p.principal.TenantID, id)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	if row.SourceKind == store.FlowSourceChange && row.SourceID != nil {
		s.resubmitChange(w, r, *row.SourceID, body.Reason)
		return
	}
	req, err := s.flow.Resubmit(r.Context(), p.principal, id, body.Reason, body.Detail)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, req)
}

func (s *Server) handleResubmitChange(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	var body resubmitBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	s.resubmitChange(w, r, id, body.Reason)
}

// resubmitChange files a denied, expired or cancelled change request again.
// The requester must still be allowed to make the change themselves, as
// they had to be when they first asked.
func (s *Server) resubmitChange(w http.ResponseWriter, r *http.Request, id uuid.UUID, reason string) {
	p, ok := s.inboxReader(w, r)
	if !ok {
		return
	}
	old, err := s.db.GetChangeApproval(r.Context(), p.principal.TenantID, id)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	if perm, gated := gatedPermission(old.Action); gated {
		if _, ok := s.require(w, r, perm); !ok {
			return
		}
	}
	a, err := s.changes.Resubmit(r.Context(), p.principal, id, reason)
	if err != nil {
		if errors.Is(err, changeapproval.ErrNotResubmittable) {
			s.flowError(w, r, err)
			return
		}
		s.changeError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, a)
}

type emergencyBody struct {
	Reason string `json:"reason"`
}

// handleEmergencyFlow is the emergency override: an owner, signed in (not a
// token), with a fresh second factor and a reason of at least 20
// characters, on a request whose policy allows it. Audited as
// approval.emergency_override and told to every owner and admin.
func (s *Server) handleEmergencyFlow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	if p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "approval_request", r.PathValue("id"), map[string]any{"reason": "emergency approval is owner-only"})
		writeError(w, r, http.StatusForbidden, "only an owner can take an emergency approval")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	var body emergencyBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		s.flowError(w, r, approvalflow.ErrMachine)
		return
	}
	if !s.requireStepUp(w, r, p, "approval.emergency_override") {
		return
	}
	o, needsSource, err := s.flow.Emergency(r.Context(), p, id, body.Reason)
	if err != nil {
		s.flowError(w, r, err)
		return
	}
	out := map[string]any{"request": o.Request, "final": o.Final}
	if needsSource {
		// The override is taken; the change or the endpoint request is
		// still decided on its own page, with its own checks, and this
		// person's approval there completes every remaining stage.
		out["decide_at"] = decideAt(o.Request)
		out["source_id"] = o.Request.SourceID
		out["message"] = "Emergency approval taken. Approve the request on its own page to apply it; the remaining stages are skipped."
	}
	writeJSON(w, r, http.StatusOK, out)
}

type departmentBody struct {
	Department string `json:"department"`
}

// handleSetDepartment sets a member's department, which department-based
// approvers match. Admin-only, like the member's other settings.
func (s *Server) handleSetDepartment(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return
	}
	var body departmentBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	dept := strings.TrimSpace(body.Department)
	if len(dept) > 200 {
		writeError(w, r, http.StatusBadRequest, "the department must be 200 characters or fewer")
		return
	}
	uid := p.UserID
	changed, err := s.db.SetUserDepartment(r.Context(), p.TenantID, id, dept, &store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "user.department",
		TargetType: "user", TargetID: id.String(),
		Detail: mustMarshal(map[string]any{"department": dept}),
	})
	if err != nil {
		if errors.Is(err, store.ErrFlowUserNotFound) {
			writeError(w, r, http.StatusNotFound, "member not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "department": dept, "changed": changed})
}
