package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Automation workflows (PRD Part D item 18). The engine is
// internal/server/automation (workflows*.go); this is its console surface.
//
//	GET  /api/v1/workflows/catalogue                         triggers, operators, actions with risk and params
//	GET  /api/v1/workflows                                   list
//	POST /api/v1/workflows                                   create (version 1, switched off)
//	GET  /api/v1/workflows/{id}                              workflow, versions, current pre-authorisations
//	POST /api/v1/workflows/{id}/versions                     save the next version
//	POST /api/v1/workflows/{id}/enable | /disable            switch on or off
//	POST /api/v1/workflows/{id}/dry-run                      preview: targets, gates, no side effects
//	POST /api/v1/workflows/{id}/run                          run now with sample fields
//	POST /api/v1/workflows/{id}/versions/{version}/preauthorise   pre-authorise one R3 action
//	GET  /api/v1/workflow-runs[?workflow_id=]                run history
//	GET  /api/v1/workflow-runs/{id}                          one run: steps, targets, log
//
// # Who may
//
// Reading is incident.triage: the people who work the incidents these
// workflows act on. Saving, switching on, previewing and running is
// policy.publish -- a workflow is a standing rule, like a policy -- AND the
// permission each of its actions needs (automation.PermissionFor): a person
// who may not isolate a device cannot write, enable or run a workflow that
// does. Pre-authorising an R3 action is approval.configure plus the
// action's permission, with step-up, by someone other than the version's
// author. Every write is audited in the transaction that makes it.

func (s *Server) setupWorkflows(w *automation.Workflows) {
	if w != nil {
		s.workflows = w
		return
	}
	// Tests and a server main did not wire: an engine that acts when the
	// API calls it (dry run, run now queues) with the same executors main
	// gives its loop. Nothing runs the loop here.
	deps := automation.ExecutorDeps{Automation: s.automation, Scripts: s.scripts.svc, Patch: s.patch, ITOps: s.itops}
	if s.commands != nil {
		deps.Wake = s.commands.Pending().Notify
	}
	s.workflows = automation.NewWorkflows(automation.WorkflowOptions{
		DB: s.db, Log: s.log, Executors: automation.DefaultExecutors(deps),
	})
}

// Workflows is the engine the API uses, for main to start its loop and
// wire event sources when it did not build one itself.
func (s *Server) Workflows() *automation.Workflows { return s.workflows }

func (s *Server) workflowActor(r *http.Request, p tenancy.Principal) automation.WorkflowActor {
	a := automation.WorkflowActor{UserID: p.UserID, Email: p.Email, AuditExtra: map[string]any{}}
	if p.ElevationGrantID != uuid.Nil {
		a.AuditExtra["elevation_grant"] = p.ElevationGrantID.String()
	}
	if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
		a.AuditExtra["step_up"] = stepUp
	}
	return a
}

// workflowError maps engine and store errors onto statuses.
func (s *Server) workflowError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, automation.ErrWorkflowInvalid):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrWorkflowNotFound), errors.Is(err, store.ErrWorkflowRunNotFound):
		writeError(w, r, http.StatusNotFound, "no such workflow")
	case errors.Is(err, store.ErrWorkflowNameTaken):
		writeError(w, r, http.StatusConflict, "a workflow with that name exists")
	case errors.Is(err, store.ErrWorkflowVersionStale):
		writeErrorCode(w, r, http.StatusConflict, "stale_version",
			"someone saved this workflow since you opened it; reload and apply your change again", nil)
	case errors.Is(err, store.ErrWorkflowBusy):
		writeError(w, r, http.StatusConflict, "this workflow has a run in progress; stop it or let it finish, then delete the workflow")
	case errors.Is(err, store.ErrPreauthExists):
		writeError(w, r, http.StatusConflict, "that action of this version is already pre-authorised")
	case errors.Is(err, automation.ErrSameAuthor):
		writeError(w, r, http.StatusForbidden, "the version's author cannot pre-authorise it; ask someone else")
	case errors.Is(err, automation.ErrConditionsNotMet):
		writeError(w, r, http.StatusUnprocessableEntity, "the workflow's conditions do not hold for those fields")
	default:
		s.fail(w, r, err)
	}
}

// requireActionPermissions refuses a caller who lacks the permission any of
// a definition's actions needs.
func (s *Server) requireActionPermissions(w http.ResponseWriter, r *http.Request, p tenancy.Principal,
	actions []automation.Action) bool {

	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	for i, a := range actions {
		if perm := automation.PermissionFor(a); perm != "" && !set.Has(perm) {
			s.auditOn(r, p, "authz.denied", "permission", string(perm), map[string]any{
				"permission": string(perm), "workflow_action": a.Type, "action_index": i,
			})
			writeError(w, r, http.StatusForbidden,
				"action "+strconv.Itoa(i+1)+" ("+a.Type+") needs the "+string(perm)+" permission, which you do not hold")
			return false
		}
	}
	return true
}

func workflowIDOr400(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed workflow id")
		return uuid.Nil, false
	}
	return id, true
}

// --- reading -------------------------------------------------------------------

func (s *Server) handleWorkflowCatalogue(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.require(w, r, rbac.IncidentTriage); !ok {
		return
	}
	risks := []map[string]any{}
	for _, lv := range []automation.Risk{automation.R0, automation.R1, automation.R2, automation.R3, automation.R4} {
		risks = append(risks, map[string]any{"level": lv, "label": lv.Label(), "hard_cap": automation.HardCap(lv)})
	}
	tiers := map[string]automation.Risk{}
	for _, t := range []string{"read_only", "change", "high"} {
		tiers[t] = automation.ScriptTierRisk(t)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"triggers": automation.Triggers,
		"operators": map[string][]string{
			automation.FieldString: {"eq", "neq", "in", "contains", "exists"},
			automation.FieldNumber: {"eq", "neq", "in", "gte", "lte", "exists"},
			automation.FieldUUID:   {"eq", "neq", "in", "exists"},
			automation.FieldBool:   {"eq", "neq", "exists"},
			automation.FieldList:   {"contains", "exists"},
		},
		"actions":           automation.Catalogue,
		"risk_levels":       risks,
		"script_tier_risk":  tiers,
		"approvals_enabled": s.workflows.HasGate(),
	})
}

func (s *Server) handleListWorkflows(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	wfs, err := s.db.ListWorkflows(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if wfs == nil {
		wfs = []store.Workflow{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"workflows": wfs})
}

func (s *Server) handleGetWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	wf, err := s.db.GetWorkflow(r.Context(), p.TenantID, id)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	versions, err := s.db.ListWorkflowVersions(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	preauths, err := s.db.WorkflowPreauths(r.Context(), p.TenantID, id, wf.CurrentVersion)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if preauths == nil {
		preauths = []store.WorkflowPreauth{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"workflow": wf, "versions": versions, "preauthorisations": preauths})
}

func (s *Server) handleListWorkflowRuns(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	var wfID *uuid.UUID
	if q := r.URL.Query().Get("workflow_id"); q != "" {
		id, err := uuid.Parse(q)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed workflow id")
			return
		}
		wfID = &id
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.db.ListWorkflowRuns(r.Context(), p.TenantID, wfID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if runs == nil {
		runs = []store.WorkflowRun{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleGetWorkflowRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed run id")
		return
	}
	d, err := s.workflows.Detail(r.Context(), p.TenantID, id)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, d)
}

// --- writing -------------------------------------------------------------------

type workflowRequest struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Note        string          `json:"note"`
	Definition  json.RawMessage `json:"definition"`
	// Base is the version the editor started from (new versions only).
	Base int `json:"base"`
}

// prepareWorkflow validates a definition and the caller's right to each
// of its actions; false when it answered.
func (s *Server) prepareWorkflow(w http.ResponseWriter, r *http.Request, p tenancy.Principal, raw json.RawMessage) bool {
	if len(raw) == 0 {
		writeError(w, r, http.StatusBadRequest, "a definition is required")
		return false
	}
	def, _, err := s.workflows.Prepare(r.Context(), p.TenantID, raw)
	if err != nil {
		s.workflowError(w, r, err)
		return false
	}
	return s.requireActionPermissions(w, r, p, def.Actions)
}

func (s *Server) handleCreateWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req workflowRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !s.prepareWorkflow(w, r, p, req.Definition) {
		return
	}
	name, desc := "", ""
	if req.Name != nil {
		name = *req.Name
	}
	if req.Description != nil {
		desc = *req.Description
	}
	wf, err := s.workflows.Create(r.Context(), p.TenantID, s.workflowActor(r, p), name, desc, req.Note, req.Definition)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"workflow": wf})
}

func (s *Server) handleWorkflowVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	var req workflowRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Base < 1 {
		writeError(w, r, http.StatusBadRequest, "base (the version you started from) is required")
		return
	}
	if !s.prepareWorkflow(w, r, p, req.Definition) {
		return
	}
	wf, err := s.workflows.Revise(r.Context(), p.TenantID, s.workflowActor(r, p), id, req.Base,
		req.Name, req.Description, req.Note, req.Definition)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"workflow": wf})
}

// currentDefinition reads a workflow's current version and checks the
// caller may do each of its actions; false when it answered.
func (s *Server) currentDefinition(w http.ResponseWriter, r *http.Request, p tenancy.Principal, id uuid.UUID) (store.Workflow, bool) {
	wf, err := s.db.GetWorkflow(r.Context(), p.TenantID, id)
	if err != nil {
		s.workflowError(w, r, err)
		return store.Workflow{}, false
	}
	def, err := s.workflows.Definition(wf.Current)
	if err != nil {
		s.fail(w, r, err)
		return store.Workflow{}, false
	}
	return wf, s.requireActionPermissions(w, r, p, def.Actions)
}

func (s *Server) setWorkflowEnabled(w http.ResponseWriter, r *http.Request, on bool) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	// Switching off is always allowed to a publisher; switching on makes
	// the workflow act, so it needs every action's permission too.
	if on {
		if _, ok := s.currentDefinition(w, r, p, id); !ok {
			return
		}
	}
	wf, err := s.workflows.SetEnabled(r.Context(), p.TenantID, s.workflowActor(r, p), id, on)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"workflow": wf})
}

// handleDeleteWorkflow deletes a workflow. It needs what editing one needs:
// the publish permission and the permission each of its actions needs.
// Audited by the store in the same transaction.
func (s *Server) handleDeleteWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	if _, ok := s.currentDefinition(w, r, p, id); !ok {
		return
	}
	if _, err := s.workflows.Delete(r.Context(), p.TenantID, s.workflowActor(r, p), id); err != nil {
		s.workflowError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleEnableWorkflow(w http.ResponseWriter, r *http.Request) {
	s.setWorkflowEnabled(w, r, true)
}

func (s *Server) handleDisableWorkflow(w http.ResponseWriter, r *http.Request) {
	s.setWorkflowEnabled(w, r, false)
}

type workflowFieldsRequest struct {
	Version int            `json:"version"`
	Fields  map[string]any `json:"fields"`
}

// handleWorkflowDryRun previews a version against sample fields. It reads
// and writes nothing but the answer, so it is not audited.
func (s *Server) handleWorkflowDryRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	var req workflowFieldsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	preview, err := s.workflows.DryRun(r.Context(), p.TenantID, id, req.Version, req.Fields)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, preview)
}

// handleRunWorkflow starts the current version now. The caller becomes the
// run's triggerer, so they cannot approve its R3/R4 actions themselves.
func (s *Server) handleRunWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	var req workflowFieldsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if _, ok := s.currentDefinition(w, r, p, id); !ok {
		return
	}
	run, err := s.workflows.RunNow(r.Context(), p.TenantID, s.workflowActor(r, p), id, req.Fields)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{"run": run})
}

type preauthRequest struct {
	ActionIndex int    `json:"action_index"`
	MaxTargets  int    `json:"max_targets"`
	Reason      string `json:"reason"`
}

// handlePreauthoriseWorkflow records a narrow pre-authorisation of one R3
// action of one version. A sensitive act: approval.configure, the action's
// own permission, step-up, and never the version's author.
func (s *Server) handlePreauthoriseWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	id, ok := workflowIDOr400(w, r)
	if !ok {
		return
	}
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || version < 1 {
		writeError(w, r, http.StatusBadRequest, "malformed version")
		return
	}
	var req preauthRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	v, err := s.db.GetWorkflowVersion(r.Context(), p.TenantID, id, version)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	if v.AuthorID != nil && *v.AuthorID == p.UserID {
		s.workflowError(w, r, automation.ErrSameAuthor)
		return
	}
	def, err := s.workflows.Definition(v)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.ActionIndex < 0 || req.ActionIndex >= len(def.Actions) {
		writeError(w, r, http.StatusBadRequest, "no such action in this version")
		return
	}
	if !s.requireActionPermissions(w, r, p, def.Actions[req.ActionIndex:req.ActionIndex+1]) {
		return
	}
	if !s.requireStepUp(w, r, p, "workflow.preauthorise") {
		return
	}
	pa, err := s.workflows.Preauthorise(r.Context(), p.TenantID, s.workflowActor(r, p), id, version,
		req.ActionIndex, req.MaxTargets, req.Reason)
	if err != nil {
		s.workflowError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"preauthorisation": pa})
}
