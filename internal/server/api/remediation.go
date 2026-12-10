package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/remediation"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Discovery remediation (PRD 39): preview and run actions over findings, the
// per-finding history, undo, before/after exposure, and the owner's answers
// on a clean-up link. The workflow lives in internal/server/remediation.
//
// Who may: running a remediation changes or removes people's files, so it is
// an administrator's act (adminOr403, as for the quarantine release it sits
// beside); reading the history and the exposure report is open to the console
// roles that read the inventory. Deleting goes further: it always waits for a
// second person (store.ChangeActionDiscoveryDelete), whatever the workspace's
// approval settings say.

func (s *Server) setupRemediation() {
	opt := remediation.Options{
		Owners: s.automation, Approvals: s.changes, Notify: s.notify, Log: s.log,
	}
	if s.itops != nil {
		opt.Signer = s.itops
	}
	if s.commands != nil {
		opt.Waker = s.commands.Pending()
	}
	s.remediation = remediation.New(s.db, opt)
	s.changes.Register(store.ChangeActionDiscoveryDelete, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			if _, err := remediation.ValidateDeleteParams(raw); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, _ tenancy.Principal, a store.ChangeApproval) error {
			dp, err := remediation.ValidateDeleteParams(a.Params)
			if err != nil {
				return err
			}
			return store.SetBatchStatusTx(ctx, tx, dp.BatchID, store.BatchDispatched, "")
		},
		// The grants are signed only now, after the second person, and each
		// carries this approval's id.
		AfterCommit: func(ctx context.Context, _ tenancy.Principal, a store.ChangeApproval) error {
			return s.remediation.DispatchApprovedDelete(ctx, a)
		},
	})
}

func (s *Server) remediationRoutes() {
	s.mux.Handle("GET /api/v1/remediation/settings", s.authenticated(s.handleGetRemediationSettings))
	s.mux.Handle("PUT /api/v1/remediation/settings", s.authenticated(s.handlePutRemediationSettings))
	s.mux.Handle("POST /api/v1/remediation/preview", s.authenticated(s.handleRemediationPreview))
	s.mux.Handle("POST /api/v1/remediation/run", s.authenticated(s.handleRemediationRun))
	s.mux.Handle("GET /api/v1/remediation/actions", s.authenticated(s.handleListRemediation))
	s.mux.Handle("POST /api/v1/remediation/actions/{id}/undo", s.authenticated(s.handleUndoRemediation))
	s.mux.Handle("GET /api/v1/remediation/exposure", s.authenticated(s.handleRemediationExposure))
	s.mux.Handle("GET /api/v1/findings/{id}/remediation", s.authenticated(s.handleFindingRemediation))
	// The owner's answers on a clean-up link, beside /cleanup/confirm.
	s.mux.HandleFunc("POST /api/v1/cleanup/keep", s.handleKeepCleanupLink)
	s.mux.HandleFunc("POST /api/v1/cleanup/ask-remediation", s.handleAskRemediationLink)
	// Escalate owners past their deadline now, rather than at the next sweep.
	s.mux.Handle("POST /api/v1/cleanup-tasks/escalate", s.authenticated(s.handleEscalateCleanup))
}

func (s *Server) remediationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, remediation.ErrUnknownAction), errors.Is(err, remediation.ErrReason),
		errors.Is(err, remediation.ErrBadLabel):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "remediation: "))
	case errors.Is(err, remediation.ErrTooMany), errors.Is(err, remediation.ErrNothingToDo),
		errors.Is(err, remediation.ErrCountChanged), errors.Is(err, remediation.ErrNotUndoable):
		writeError(w, r, http.StatusConflict, strings.TrimPrefix(err.Error(), "remediation: "))
	case errors.Is(err, remediation.ErrNotConfigured), errors.Is(err, remediation.ErrApprovalNeeded):
		writeError(w, r, http.StatusServiceUnavailable, strings.TrimPrefix(err.Error(), "remediation: "))
	case errors.Is(err, store.ErrRemediationNotFound):
		writeError(w, r, http.StatusNotFound, "not found")
	case errors.Is(err, changeapproval.ErrReasonTooShort):
		writeError(w, r, http.StatusBadRequest, "a reason of at least 10 characters is required")
	default:
		s.fail(w, r, err)
	}
}

// reader admits the console roles that read the inventory: everyone signed
// in except the employee role, which never reaches this far (employeeAllowed).
func (s *Server) remediationReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return p, false
	}
	if p.Role == roleEmployee {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return p, false
	}
	return p, true
}

func (s *Server) handleGetRemediationSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.remediationReader(w, r)
	if !ok {
		return
	}
	st, err := s.db.GetRemediationSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

// validSecureFolder checks a secure folder for one OS: absolute in that OS's
// form, no parent references, no control characters.
func validSecureFolder(path string, windows bool) bool {
	if path == "" || utf8.RuneCountInString(path) > 512 || strings.Contains(path, "..") {
		return false
	}
	for _, c := range path {
		if c < 0x20 {
			return false
		}
	}
	if windows {
		return len(path) >= 3 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
			path[1] == ':' && path[2] == '\\'
	}
	return strings.HasPrefix(path, "/") && filepath.Clean(path) != "/"
}

func (s *Server) handlePutRemediationSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var body store.RemediationSettings
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	switch {
	case !validSecureFolder(body.MoveDestWindows, true):
		writeError(w, r, http.StatusBadRequest, `the Windows secure folder must be an absolute path such as C:\ProgramData\Secure`)
		return
	case !validSecureFolder(body.MoveDestMacOS, false), !validSecureFolder(body.MoveDestLinux, false):
		writeError(w, r, http.StatusBadRequest, "the macOS and Linux secure folders must be absolute paths, not /")
		return
	case body.UndoDays < 1 || body.UndoDays > 90:
		writeError(w, r, http.StatusBadRequest, "the undo window is 1 to 90 days")
		return
	case body.OwnerDeadlineDays < 1 || body.OwnerDeadlineDays > 60:
		writeError(w, r, http.StatusBadRequest, "the owner's deadline is 1 to 60 days")
		return
	case body.MaxBulkTargets < 1 || body.MaxBulkTargets > 5000:
		writeError(w, r, http.StatusBadRequest, "the most files one run may touch is 1 to 5000")
		return
	}
	if err := s.db.PutRemediationSettings(r.Context(), p.TenantID, body, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "remediation.settings", "remediation_settings", p.TenantID.String(), map[string]any{
		"move_dest_windows": body.MoveDestWindows, "move_dest_macos": body.MoveDestMacOS,
		"move_dest_linux": body.MoveDestLinux, "undo_days": body.UndoDays,
		"owner_deadline_days": body.OwnerDeadlineDays, "max_bulk_targets": body.MaxBulkTargets,
	})
	st, err := s.db.GetRemediationSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

func readRemediationRequest(w http.ResponseWriter, r *http.Request) (remediation.Request, bool) {
	var req remediation.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return req, false
	}
	if len(req.Filter.FindingIDs) > 5000 || utf8.RuneCountInString(req.Filter.PathContains) > 512 ||
		utf8.RuneCountInString(req.Reason) > 1000 || utf8.RuneCountInString(req.Label) > 64 {
		writeError(w, r, http.StatusBadRequest, "the request is too large")
		return req, false
	}
	return req, true
}

// handleRemediationPreview is the dry run: POST /api/v1/remediation/preview.
func (s *Server) handleRemediationPreview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	req, ok := readRemediationRequest(w, r)
	if !ok {
		return
	}
	// Cloud and database findings go to their connector's actions.
	if ids, conn, err := s.connectorFindingIDs(r.Context(), p.TenantID, req); err != nil {
		s.connectorRemediationError(w, r, err)
		return
	} else if conn {
		cpv, _, err := s.planConnectorRun(r.Context(), p.TenantID, req, ids)
		if err != nil {
			s.connectorRemediationError(w, r, err)
			return
		}
		view := s.peopleView(r)
		for i, path := range cpv.SamplePaths {
			cpv.SamplePaths[i] = view.Path(path, false)
		}
		writeJSON(w, r, http.StatusOK, cpv)
		return
	}
	pv, _, err := s.remediation.Plan(r.Context(), p.TenantID, req)
	if err != nil {
		s.remediationError(w, r, err)
		return
	}
	view := s.peopleView(r)
	for i, path := range pv.SamplePaths {
		pv.SamplePaths[i] = view.Path(path, false)
	}
	writeJSON(w, r, http.StatusOK, pv)
}

// handleRemediationRun: POST /api/v1/remediation/run.
func (s *Server) handleRemediationRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	req, ok := readRemediationRequest(w, r)
	if !ok {
		return
	}
	if ids, conn, err := s.connectorFindingIDs(r.Context(), p.TenantID, req); err != nil {
		s.connectorRemediationError(w, r, err)
		return
	} else if conn {
		out, err := s.runConnectorRemediation(r, p, req, ids)
		if err != nil {
			s.connectorRemediationError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, out)
		return
	}
	res, err := s.remediation.Run(r.Context(), p, req)
	if err != nil {
		s.remediationError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, res)
}

func optionalUUID(w http.ResponseWriter, r *http.Request, name string) (*uuid.UUID, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return nil, true
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed "+name)
		return nil, false
	}
	return &id, true
}

func (s *Server) listRemediation(w http.ResponseWriter, r *http.Request, p tenancy.Principal, f store.RemediationListFilter) {
	if err := s.remediation.Reconcile(r.Context(), p.TenantID); err != nil {
		s.log.Warn("remediation: reconcile failed", "err", err)
	}
	rows, err := s.db.ListRemediationActions(r.Context(), p.TenantID, f, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	for i := range rows {
		rows[i].Path = view.Path(rows[i].Path, false)
		rows[i].ResultPath = view.Path(rows[i].ResultPath, false)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"actions": rows})
}

// handleListRemediation: GET /api/v1/remediation/actions.
func (s *Server) handleListRemediation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.remediationReader(w, r)
	if !ok {
		return
	}
	f := store.RemediationListFilter{Status: r.URL.Query().Get("status"), Limit: queryLimit(r)}
	if f.FindingID, ok = optionalUUID(w, r, "finding_id"); !ok {
		return
	}
	if f.BatchID, ok = optionalUUID(w, r, "batch_id"); !ok {
		return
	}
	if f.DeviceID, ok = optionalUUID(w, r, "device_id"); !ok {
		return
	}
	s.listRemediation(w, r, p, f)
}

// handleFindingRemediation: GET /api/v1/findings/{id}/remediation, one
// finding's history.
func (s *Server) handleFindingRemediation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.remediationReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed finding id")
		return
	}
	if s.connectorFindingRemediation(w, r, p, id) {
		return
	}
	s.listRemediation(w, r, p, store.RemediationListFilter{FindingID: &id})
}

// handleUndoRemediation: POST /api/v1/remediation/actions/{id}/undo {reason}.
func (s *Server) handleUndoRemediation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed action id")
		return
	}
	reason, ok := s.reasonOr400(w, r)
	if !ok {
		return
	}
	if err := s.remediation.Reconcile(r.Context(), p.TenantID); err != nil {
		s.log.Warn("remediation: reconcile failed", "err", err)
	}
	a, err := s.remediation.Undo(r.Context(), p, id, reason)
	if err != nil {
		s.remediationError(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.remediate.undo", "remediation_action", id.String(), map[string]any{
		"action": a.Action, "reason": reason, "device_id": a.DeviceID.String(),
	})
	writeJSON(w, r, http.StatusAccepted, a)
}

// handleRemediationExposure: GET /api/v1/remediation/exposure.
func (s *Server) handleRemediationExposure(w http.ResponseWriter, r *http.Request) {
	p, ok := s.remediationReader(w, r)
	if !ok {
		return
	}
	if err := s.remediation.Reconcile(r.Context(), p.TenantID); err != nil {
		s.log.Warn("remediation: reconcile failed", "err", err)
	}
	rows, err := s.db.RemediationExposure(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var before, exposed int
	for _, row := range rows {
		before += row.Before
		exposed += row.Exposed
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"labels": rows, "before": before, "exposed": exposed})
}

func (s *Server) handleEscalateCleanup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	n, err := s.remediation.EscalateOverdue(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"escalated": n})
}

// --- The owner's answers ---------------------------------------------------------

type cleanupKeepRequest struct {
	Token         string `json:"token"`
	Justification string `json:"justification"`
}

// handleKeepCleanupLink: POST /api/v1/cleanup/keep {token, justification}.
// The owner needs the file and says why; the reason is kept on the task and
// in the audit log, and the file stays where it is.
func (s *Server) handleKeepCleanupLink(w http.ResponseWriter, r *http.Request) {
	var req cleanupKeepRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	just := strings.TrimSpace(req.Justification)
	if n := utf8.RuneCountInString(just); n < 10 || n > 1000 {
		writeError(w, r, http.StatusBadRequest, "say in 10 to 1000 characters why you need to keep this file")
		return
	}
	t, err := s.automation.VerifyLink(r.Context(), req.Token)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "this link is not valid any more")
		return
	}
	kept, err := s.db.KeepCleanupTask(r.Context(), t.TenantID, t.ID, just, "owner", nil)
	if errors.Is(err, store.ErrCleanupNotOpen) {
		writeError(w, r, http.StatusConflict, "this task is already closed")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail, _ := json.Marshal(map[string]any{"via": "owner_link", "justification": just})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: t.TenantID, OccurredAt: time.Now().UTC(), ActorEmail: t.OwnerEmail,
		Action: "cleanup.owner_keep", TargetType: "cleanup_task", TargetID: t.ID.String(), Detail: detail,
	}); err != nil {
		s.log.Warn("could not audit a clean-up justification", "task", t.ID, "err", err)
	}
	writeJSON(w, r, http.StatusOK, ownerView{
		Hostname: kept.Hostname, Path: kept.Path, DataTypes: kept.DataTypes, Action: kept.Action, Status: kept.Status,
	})
}

// handleAskRemediationLink: POST /api/v1/cleanup/ask-remediation {token}.
// The owner wants the security team to secure the file for them: the task
// stays open and goes to the administrators now, not at the deadline.
func (s *Server) handleAskRemediationLink(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.readCleanupLink(w, r)
	if !ok {
		return
	}
	if t.Status != store.CleanupOpen {
		writeError(w, r, http.StatusConflict, "this task is already closed")
		return
	}
	if err := s.db.AskCleanupRemediation(r.Context(), t.TenantID, t.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := s.remediation.EscalateOverdue(r.Context(), t.TenantID); err != nil {
		s.log.Warn("could not escalate an owner's request", "task", t.ID, "err", err)
	}
	detail, _ := json.Marshal(map[string]any{"via": "owner_link"})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: t.TenantID, OccurredAt: time.Now().UTC(), ActorEmail: t.OwnerEmail,
		Action: "cleanup.owner_ask_remediation", TargetType: "cleanup_task", TargetID: t.ID.String(), Detail: detail,
	}); err != nil {
		s.log.Warn("could not audit an owner's request", "task", t.ID, "err", err)
	}
	writeJSON(w, r, http.StatusOK, ownerView{
		Hostname: t.Hostname, Path: t.Path, DataTypes: t.DataTypes, Action: t.Action, Status: t.Status,
	})
}
