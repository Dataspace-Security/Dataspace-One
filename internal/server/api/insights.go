package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/insights"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Insights (PRD Part H, P3): the intelligence plane's deterministic
// analytics, served to Reports > Insights. Reads are export.read (owner,
// admin, auditor by default) -- the same readers as Reports -- except
// behaviour indicators, which name people and are incident.triage. Every
// act here is an administrator's, and the only "act" that leads to a change
// is submitting a proposal, which files an approval request (Rule 14).
//
// Nothing here is consulted by enforcement (the three-plane rule), and a
// behaviour indicator is for human review only (Rule 23).

func (s *Server) insightsRoutes() {
	s.mux.Handle("GET /api/v1/insights/patch-priorities", s.authenticated(s.handleInsightPatchPriorities))
	s.mux.Handle("GET /api/v1/insights/findings", s.authenticated(s.handleInsightFindings))
	s.mux.Handle("POST /api/v1/insights/findings/{id}/status", s.authenticated(s.handleInsightFindingStatus))
	s.mux.Handle("POST /api/v1/insights/findings/{id}/draft", s.authenticated(s.handleInsightFindingDraft))
	s.mux.Handle("POST /api/v1/insights/run", s.authenticated(s.handleInsightRun))
	s.mux.Handle("GET /api/v1/insights/data-exposure", s.authenticated(s.handleInsightExposure))
	s.mux.Handle("GET /api/v1/insights/executive", s.authenticated(s.handleInsightExecutive))
	s.mux.Handle("GET /api/v1/insights/evidence", s.authenticated(s.handleInsightEvidence))
	s.mux.Handle("GET /api/v1/insights/proposals", s.authenticated(s.handleInsightProposals))
	s.mux.Handle("POST /api/v1/insights/proposals/{id}/submit", s.authenticated(s.handleProposalSubmit))
	s.mux.Handle("POST /api/v1/insights/proposals/{id}/applied", s.authenticated(s.handleProposalApplied))
	s.mux.Handle("POST /api/v1/insights/proposals/{id}/dismiss", s.authenticated(s.handleProposalDismiss))
	s.mux.Handle("PUT /api/v1/devices/{id}/internet-facing", s.authenticated(s.handleDeviceInternetFacing))
}

// setupInsights builds the analytics service and copies an approval
// decision onto the remediation proposal it was filed for.
func (s *Server) setupInsights(svc *insights.Service) {
	s.insights = svc
	if s.insights == nil {
		s.insights = insights.New(s.db, insights.Options{Log: s.log})
	}
	if s.patch != nil {
		s.insights.SetPatches(s.patch)
	}
	if s.notify != nil {
		s.insights.SetNotifier(s.notify)
	}
	if s.flow == nil {
		return
	}
	s.flow.OnDecided(func(ctx context.Context, r store.ApprovalFlowRequest) {
		if r.RequestType != approvalflow.TypeAutomationAction || r.SourceKind != store.FlowSourceNative {
			return
		}
		approved := r.Status == store.FlowApproved || r.Status == store.FlowEmergencyApproved
		if _, err := s.db.ProposalDecided(ctx, r.TenantID, r.ID, approved, r.DecidedBy, time.Now()); err != nil {
			s.log.Warn("insights: could not record the decision on a remediation proposal", "request", r.ID, "err", err)
		}
	})
}

// Insights is the analytics service, for main to run its pass.
func (s *Server) Insights() *insights.Service { return s.insights }

func (s *Server) handleInsightPatchPriorities(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ExportRead)
	if !ok {
		return
	}
	rows, plan, err := s.insights.Priorities(r.Context(), p.TenantID)
	if errors.Is(err, insights.ErrNoPatchPlane) {
		writeError(w, r, http.StatusServiceUnavailable, "patch control plane not configured")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []insights.PriorityRow{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rows": rows, "plan": plan})
}

var insightAreas = map[string]bool{"behaviour": true, "platform": true, "optimization": true}

// requireForArea is the permission an area's findings need: behaviour
// indicators name people.
func (s *Server) requireForArea(w http.ResponseWriter, r *http.Request, area string) (tenancy.Principal, bool) {
	if area == insights.AreaBehaviour {
		return s.require(w, r, rbac.IncidentTriage)
	}
	return s.require(w, r, rbac.ExportRead)
}

// insightFindingOut is a finding as the console reads it.
type insightFindingOut struct {
	store.InsightFinding
	SubjectPseudonymous bool `json:"subject_pseudonymous,omitempty"`
}

// maskFinding applies the workspace's pseudonym rule to a behaviour
// indicator about a person: the subject, and the subject's name wherever
// the title and explanation repeat it.
func maskFinding(f store.InsightFinding, label func(string) (string, bool)) insightFindingOut {
	out := insightFindingOut{InsightFinding: f}
	if f.SubjectKind != insights.SubjectUser {
		return out
	}
	shown, masked := label(f.SubjectLabel)
	if !masked {
		return out
	}
	name := f.SubjectLabel
	out.SubjectLabel, out.SubjectID, out.SubjectPseudonymous = shown, shown, true
	out.Title = strings.ReplaceAll(f.Title, name, shown)
	out.Explanation = json.RawMessage(strings.ReplaceAll(string(f.Explanation), jsonInner(name), jsonInner(shown)))
	return out
}

// jsonInner is s as it appears inside a JSON string.
func jsonInner(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func (s *Server) handleInsightFindings(w http.ResponseWriter, r *http.Request) {
	area := r.URL.Query().Get("area")
	if !insightAreas[area] {
		writeError(w, r, http.StatusBadRequest, "area must be behaviour, platform or optimization")
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "open", "acknowledged", "dismissed", "resolved":
	default:
		writeError(w, r, http.StatusBadRequest, "status must be open, acknowledged, dismissed or resolved")
		return
	}
	p, ok := s.requireForArea(w, r, area)
	if !ok {
		return
	}
	fs, err := s.db.ListInsightFindings(r.Context(), p.TenantID, store.InsightFilter{Area: area, Status: status})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	out := make([]insightFindingOut, 0, len(fs))
	for _, f := range fs {
		out = append(out, maskFinding(f, func(ref string) (string, bool) { return view.User(ref, false) }))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"findings": out, "area": area,
		"review_only": area == insights.AreaBehaviour})
}

type insightStatusBody struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

func (s *Server) handleInsightFindingStatus(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var b insightStatusBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	switch b.Status {
	case "open", "acknowledged", "dismissed":
	default:
		writeError(w, r, http.StatusBadRequest, "status must be open, acknowledged or dismissed")
		return
	}
	if len([]rune(b.Note)) > 1000 {
		writeError(w, r, http.StatusBadRequest, "the note is longer than 1000 characters")
		return
	}
	pc, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	// The area decides who may act, so read it first (inside the tenant).
	var area string
	if err := s.db.InTenant(r.Context(), pc.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select area from insight_findings where id = $1`, id).Scan(&area)
	}); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such finding")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	var p tenancy.Principal
	var ok bool
	if area == insights.AreaBehaviour {
		p, ok = s.require(w, r, rbac.IncidentTriage)
	} else {
		p, ok = s.requireAdmin(w, r)
	}
	if !ok {
		return
	}
	var f store.InsightFinding
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if f, err = s.db.SetInsightFindingStatusTx(ctx, tx, id, b.Status, b.Note, p.UserID, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "insight.status", "insight_finding", id.String(), map[string]any{
			"area": f.Area, "kind": f.Kind, "status": b.Status, "note": b.Note,
		})
	})
	if errors.Is(err, store.ErrInsightNotFound) {
		writeError(w, r, http.StatusNotFound, "no such finding")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	writeJSON(w, r, http.StatusOK, maskFinding(f, func(ref string) (string, bool) { return view.User(ref, false) }))
}

// handleInsightFindingDraft turns a recommendation's one-click draft into a
// remediation proposal. Drafting changes nothing; the proposal is then
// submitted for approval like any other.
func (s *Server) handleInsightFindingDraft(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var created bool
	var prop store.RemediationProposal
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		f, err := scanOneFinding(ctx, tx, id)
		if err != nil {
			return err
		}
		d, ok := insights.DraftOf(f)
		if !ok {
			return errNoDraft
		}
		prop = insights.DraftProposal(f, d)
		if created, err = s.db.InsertProposalTx(ctx, tx, p.TenantID, prop, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "remediation.draft", "insight_finding", id.String(), map[string]any{
			"action": prop.Action, "risk_level": prop.RiskLevel, "target": prop.TargetID, "created": created,
		})
	})
	switch {
	case errors.Is(err, store.ErrInsightNotFound):
		writeError(w, r, http.StatusNotFound, "no such finding")
		return
	case errors.Is(err, errNoDraft):
		writeError(w, r, http.StatusBadRequest, "this finding offers no draft")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"created": created, "action": prop.Action, "risk_level": prop.RiskLevel})
}

var errNoDraft = errors.New("insights: no draft")

func scanOneFinding(ctx context.Context, tx pgx.Tx, id uuid.UUID) (store.InsightFinding, error) {
	var f store.InsightFinding
	err := tx.QueryRow(ctx, `select id, area, kind, subject_kind, subject_id, subject_label, title, explanation
		from insight_findings where id = $1`, id).Scan(&f.ID, &f.Area, &f.Kind, &f.SubjectKind, &f.SubjectID,
		&f.SubjectLabel, &f.Title, &f.Explanation)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, store.ErrInsightNotFound
	}
	return f, err
}

func (s *Server) handleInsightRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	res, err := s.insights.SweepTenant(r.Context(), p.TenantID, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "insight.run", "workspace", p.TenantID.String(), map[string]any{
		"behaviour": res.Behaviour, "platform": res.Platform, "optimization": res.Optimization, "proposals": res.Proposals,
	})
	writeJSON(w, r, http.StatusOK, res)
}

func (s *Server) handleInsightExposure(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ExportRead)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	// Score over a wide sample, so duplicates are found across it, and
	// answer with the top of the list.
	rows, sum, err := s.insights.Exposure(r.Context(), p.TenantID, 50000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	view := s.peopleView(r)
	for i := range rows {
		rows[i].Path = view.Path(rows[i].Path, false)
		if rows[i].Owner != "" {
			rows[i].Owner, _ = view.User(rows[i].Owner, false)
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rows": rows, "summary": sum})
}

func (s *Server) handleInsightExecutive(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ExportRead)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	ex, err := s.insights.Executive(r.Context(), p.TenantID, days)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"executive": ex,
		"notes": map[string]string{
			"risk": insights.ForecastNote(ex.RiskTrend), "patch": insights.ForecastNote(ex.PatchComplianceTrend),
			"controls": insights.ForecastNote(ex.ControlsTrend), "sla": insights.ForecastNote(ex.SLATrend),
		},
	})
}

// evidenceControl is a control with the places its evidence can be read.
type evidenceControl struct {
	Ref      string                    `json:"ref"`
	Title    string                    `json:"title"`
	Severity compliance.Severity       `json:"severity"`
	Probes   []string                  `json:"probes"`
	Links    []compliance.EvidenceLink `json:"links"`
}

type evidenceFramework struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Authority string            `json:"authority"`
	Controls  []evidenceControl `json:"controls"`
}

// handleInsightEvidence is the control -> report map behind the evidence
// packs. The packs themselves are produced, signed, scheduled and retained
// by Report packs (internal/server/reportpack), which now print these links
// per control.
func (s *Server) handleInsightEvidence(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.require(w, r, rbac.ExportRead); !ok {
		return
	}
	out := []evidenceFramework{}
	for _, fw := range compliance.Frameworks() {
		ef := evidenceFramework{ID: fw.ID, Name: fw.Name, Authority: fw.Authority, Controls: []evidenceControl{}}
		for _, c := range fw.Controls {
			probes := c.Probes
			if probes == nil {
				probes = []string{}
			}
			ef.Controls = append(ef.Controls, evidenceControl{Ref: c.Ref, Title: c.Title, Severity: c.Severity,
				Probes: probes, Links: compliance.ControlLinks(c)})
		}
		out = append(out, ef)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"frameworks": out})
}

// proposalOut is a proposal with what the console needs to show it.
type proposalOut struct {
	store.RemediationProposal
	ActionLabel   string `json:"action_label"`
	NeedsApproval bool   `json:"needs_approval"`
}

func proposalView(p store.RemediationProposal) proposalOut {
	return proposalOut{RemediationProposal: p, ActionLabel: insights.ActionLabel(p.Action),
		NeedsApproval: insights.NeedsApproval(p.RiskLevel)}
}

func (s *Server) handleInsightProposals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ExportRead)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", "proposed", "submitted", "approved", "rejected", "applied", "dismissed":
	default:
		writeError(w, r, http.StatusBadRequest, "unknown status")
		return
	}
	ps, err := s.db.ListProposals(r.Context(), p.TenantID, status)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]proposalOut, 0, len(ps))
	for _, x := range ps {
		out = append(out, proposalView(x))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"proposals": out})
}

type proposalActBody struct {
	Reason string `json:"reason"`
	Note   string `json:"note"`
}

func (s *Server) proposalError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrProposalNotFound):
		writeError(w, r, http.StatusNotFound, "no such proposal")
	case errors.Is(err, store.ErrProposalState):
		writeError(w, r, http.StatusConflict, "the proposal is not in a state that allows that")
	case errors.Is(err, approvalflow.ErrInvalidPolicy):
		writeError(w, r, http.StatusConflict, err.Error())
	default:
		s.fail(w, r, err)
	}
}

// handleProposalSubmit files an R3 or R4 proposal with the approval engine
// (request type automation_action, decided under the workspace's policy for
// it; the submitter cannot decide it). An R1 or R2 proposal needs no
// approval and is marked approved by the administrator who submits it.
func (s *Server) handleProposalSubmit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "a remediation proposal is submitted by a person signed in")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var b proposalActBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason := strings.TrimSpace(b.Reason)
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 2000 {
		writeError(w, r, http.StatusBadRequest, "a reason of 10 to 2000 characters is required")
		return
	}
	now := time.Now()
	var out store.RemediationProposal
	var opened *store.ApprovalFlowRequest
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := s.db.ProposalForUpdateTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur.Status != "proposed" {
			return store.ErrProposalState
		}
		uid := p.UserID
		if !insights.NeedsApproval(cur.RiskLevel) {
			if out, err = s.db.UpdateProposalTx(ctx, tx, id, "approved", nil, reason, &uid, now); err != nil {
				return err
			}
			return s.auditInTx(ctx, tx, p, "remediation.approve", "remediation_proposal", id.String(), map[string]any{
				"action": cur.Action, "risk_level": cur.RiskLevel, "reason": reason,
				"note": "no approval needed below R3",
			})
		}
		var detail map[string]any
		_ = json.Unmarshal(cur.Detail, &detail)
		if detail == nil {
			detail = map[string]any{}
		}
		detail["proposal_id"] = cur.ID.String()
		detail["action"] = cur.Action
		detail["action_label"] = insights.ActionLabel(cur.Action)
		detail["target"] = cur.TargetLabel
		detail["rule"] = cur.Rule
		req, _, err := s.flow.OpenTx(ctx, tx, p.TenantID, approvalflow.Open{
			RequestType: approvalflow.TypeAutomationAction,
			Title:       "Remediation: " + cur.Title, Detail: detail,
			Reason: reason, RequestedBy: &uid, RequesterLabel: p.Email,
			SourceKind: store.FlowSourceNative, RiskLevel: cur.RiskLevel, RecoveryPlan: cur.RecoveryPlan,
		})
		if err != nil {
			return err
		}
		opened = &req
		if out, err = s.db.UpdateProposalTx(ctx, tx, id, "submitted", &req.ID, reason, nil, now); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "remediation.submit", "remediation_proposal", id.String(), map[string]any{
			"action": cur.Action, "risk_level": cur.RiskLevel, "approval_request_id": req.ID.String(), "reason": reason,
		})
	})
	if err != nil {
		s.proposalError(w, r, err)
		return
	}
	if opened != nil {
		// The first stage's approvers are told, as for any new request.
		s.flow.Announce(r.Context(), approvalflow.Outcome{Request: *opened, StageMoved: true})
	}
	writeJSON(w, r, http.StatusOK, proposalView(out))
}

// handleProposalApplied records that a person applied an approved proposal
// through the action's own page. The database refuses it for an R3 or R4
// proposal with no approval request behind it (0620's check).
func (s *Server) handleProposalApplied(w http.ResponseWriter, r *http.Request) {
	s.moveProposal(w, r, "applied", map[string]bool{"approved": true}, "remediation.applied")
}

func (s *Server) handleProposalDismiss(w http.ResponseWriter, r *http.Request) {
	s.moveProposal(w, r, "dismissed", map[string]bool{"proposed": true, "rejected": true, "approved": true}, "remediation.dismiss")
}

func (s *Server) moveProposal(w http.ResponseWriter, r *http.Request, to string, from map[string]bool, action string) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var b proposalActBody
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &b); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	if len([]rune(b.Note)) > 2000 {
		writeError(w, r, http.StatusBadRequest, "the note is longer than 2000 characters")
		return
	}
	var out store.RemediationProposal
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := s.db.ProposalForUpdateTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if !from[cur.Status] {
			return store.ErrProposalState
		}
		if out, err = s.db.UpdateProposalTx(ctx, tx, id, to, nil, b.Note, nil, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, action, "remediation_proposal", id.String(), map[string]any{
			"action": cur.Action, "risk_level": cur.RiskLevel, "from": cur.Status, "note": b.Note,
		})
	})
	if err != nil {
		s.proposalError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, proposalView(out))
}

type internetFacingBody struct {
	InternetFacing *bool `json:"internet_facing"`
}

// handleDeviceInternetFacing records an administrator's statement that a
// device faces the internet, for patch prioritisation and data exposure.
func (s *Server) handleDeviceInternetFacing(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var b internetFacingBody
	if err := decodeJSON(w, r, &b); err != nil || b.InternetFacing == nil {
		writeError(w, r, http.StatusBadRequest, "internet_facing (true or false) is required")
		return
	}
	var found bool
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if found, err = s.db.SetDeviceInternetFacingTx(ctx, tx, id, *b.InternetFacing, time.Now()); err != nil || !found {
			return err
		}
		return s.auditInTx(ctx, tx, p, "device.internet_facing", "device", id.String(), map[string]any{
			"internet_facing": *b.InternetFacing,
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !found {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "internet_facing": *b.InternetFacing})
}
