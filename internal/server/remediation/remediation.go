// Package remediation acts on what discovery found (PRD 39): encrypt a file
// where it is, apply a label, move it to the workspace's secure folder, put it
// in the quarantine vault, delete it once a second person has approved, or
// ask its owner to deal with it -- for one finding or a filtered set of them.
//
// # The rules it keeps
//
//   - A bulk run is previewed first (how many files, a sample of paths, which
//     devices) and is refused above the workspace's maximum; the run itself
//     must name the count the person was shown, so a set that grew between
//     preview and click is not acted on blind.
//   - Every action that changes or removes a file travels as a command whose
//     grant is signed with the tenant key the device pinned
//     (protocol.CommandKindRemediate). A delete grant is signed only after a
//     change approval by a different person, and carries that approval's id;
//     the agent refuses a delete without one.
//   - Each action is a row (store.RemediationAction) that records what the
//     device answered. A move or a quarantine can be undone for the
//     workspace's undo window.
//   - Asking the owner opens a clean-up task with a deadline; an owner who
//     does not answer by then is escalated to the administrators.
package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// SampleSize is how many paths a preview shows.
const SampleSize = 10

// Errors a caller maps to HTTP statuses.
var (
	ErrUnknownAction  = errors.New("remediation: unknown action")
	ErrReason         = errors.New("remediation: a reason of at least 10 characters is required")
	ErrTooMany        = errors.New("remediation: the filter selects more files than one run may touch; narrow it")
	ErrNothingToDo    = errors.New("remediation: the filter selects no file this action can be applied to")
	ErrCountChanged   = errors.New("remediation: the number of files changed since the preview; preview again")
	ErrNotUndoable    = errors.New("remediation: this action cannot be undone (only a done move or quarantine, inside its undo window)")
	ErrNotConfigured  = errors.New("remediation: device commands and a key encryption key are needed on this deployment")
	ErrBadLabel       = errors.New("remediation: a label is required to apply one")
	ErrApprovalNeeded = errors.New("remediation: deleting files needs the approval engine on this deployment")
)

// Signer signs remediation grants (itops.Service).
type Signer interface {
	Ready() bool
	RemediationGrant(ctx context.Context, tenantID, deviceID uuid.UUID, g protocol.RemediationGrant) (protocol.SignedRemediationGrant, error)
}

// Waker wakes a device's command long-poll (commands.PendingNotifier).
type Waker interface {
	Notify(tenantID, deviceID uuid.UUID)
}

// Owners opens a clean-up task and emails its owner (automation.Service).
type Owners interface {
	CreateCleanupTask(ctx context.Context, tenantID uuid.UUID, f store.Finding, action string, by *uuid.UUID, notifyOwner bool) (store.CleanupTask, bool, error)
}

// Approvals files a change approval (changeapproval.Service).
type Approvals interface {
	Request(ctx context.Context, p tenancy.Principal, action string, params any, reason string) (store.ChangeApproval, error)
}

// Service is the workflow.
type Service struct {
	db        *store.DB
	signer    Signer
	wake      Waker
	owners    Owners
	approvals Approvals
	notify    *notify.Service
	log       *slog.Logger
	now       func() time.Time
}

// Options wire a Service. Signer and Waker are needed for the device
// actions; without them only labelling (unsigned, as today) and asking the
// owner work.
type Options struct {
	Signer    Signer
	Waker     Waker
	Owners    Owners
	Approvals Approvals
	Notify    *notify.Service
	Log       *slog.Logger
	Now       func() time.Time
}

// New builds a Service.
func New(db *store.DB, o Options) *Service {
	s := &Service{db: db, signer: o.Signer, wake: o.Waker, owners: o.Owners, approvals: o.Approvals,
		notify: o.Notify, log: o.Log, now: o.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Request is one remediation run, single or bulk.
type Request struct {
	Action string                  `json:"action"`
	Filter store.RemediationFilter `json:"filter"`
	// Label is the label to apply, for the label action.
	Label  string `json:"label,omitempty"`
	Reason string `json:"reason"`
	// ExpectCount is the eligible count the preview showed; a run whose
	// count differs is refused (ErrCountChanged).
	ExpectCount int `json:"expect_count"`
}

// DeviceCount is how many files of a run are on one device.
type DeviceCount struct {
	DeviceID uuid.UUID `json:"device_id"`
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Files    int       `json:"files"`
}

// Skip is a reason files the filter selected will not be acted on.
type Skip struct {
	Reason string `json:"reason"`
	Files  int    `json:"files"`
}

// Preview is a dry run: what a run would do, without doing it.
type Preview struct {
	Action        string        `json:"action"`
	Matched       int           `json:"matched"`
	Eligible      int           `json:"eligible"`
	MaxTargets    int           `json:"max_targets"`
	OverLimit     bool          `json:"over_limit"`
	SamplePaths   []string      `json:"sample_paths"`
	Devices       []DeviceCount `json:"devices"`
	Skipped       []Skip        `json:"skipped"`
	NeedsApproval bool          `json:"needs_approval"`
	// Undoable says whether the action can be put back afterwards, and for
	// how many days.
	UndoDays int `json:"undo_days,omitempty"`
}

func validate(req Request) error {
	if !store.ValidRemediationAction(req.Action) {
		return ErrUnknownAction
	}
	if req.Action == store.RemediateLabel && strings.TrimSpace(req.Label) == "" {
		return ErrBadLabel
	}
	return nil
}

// eligible reports whether a target can take the action, and why not.
func eligible(action string, t store.RemediationTarget, settings store.RemediationSettings) (bool, string) {
	if t.Busy {
		return false, "already has an action waiting"
	}
	switch action {
	case store.RemediateMove:
		dest := settings.MoveDestFor(t.OS)
		if dest == "" {
			return false, "no secure folder is set for this operating system"
		}
		if strings.HasPrefix(strings.ToLower(t.Path), strings.ToLower(dest)) {
			return false, "already in the secure folder"
		}
	case store.RemediateEncrypt:
		if strings.HasSuffix(strings.ToLower(t.Path), ".dssenc") {
			return false, "already encrypted"
		}
	}
	return true, ""
}

// Plan previews a run and returns the targets it would act on.
func (s *Service) Plan(ctx context.Context, tenantID uuid.UUID, req Request) (Preview, []store.RemediationTarget, error) {
	if err := validate(req); err != nil {
		return Preview{}, nil, err
	}
	settings, err := s.db.GetRemediationSettings(ctx, tenantID)
	if err != nil {
		return Preview{}, nil, err
	}
	targets, total, err := s.db.RemediationTargets(ctx, tenantID, req.Filter, settings.MaxBulkTargets+1)
	if err != nil {
		return Preview{}, nil, err
	}
	pv := Preview{
		Action: req.Action, Matched: total, MaxTargets: settings.MaxBulkTargets,
		OverLimit: total > settings.MaxBulkTargets, SamplePaths: []string{}, Devices: []DeviceCount{}, Skipped: []Skip{},
		NeedsApproval: req.Action == store.RemediateDelete,
	}
	if req.Action == store.RemediateMove || req.Action == store.RemediateQuarantine {
		pv.UndoDays = settings.UndoDays
	}
	var (
		chosen  []store.RemediationTarget
		skipped = map[string]int{}
		devices = map[uuid.UUID]*DeviceCount{}
	)
	for _, t := range targets {
		if len(chosen) >= settings.MaxBulkTargets {
			break
		}
		ok, why := eligible(req.Action, t, settings)
		if !ok {
			skipped[why]++
			continue
		}
		chosen = append(chosen, t)
		if len(pv.SamplePaths) < SampleSize {
			pv.SamplePaths = append(pv.SamplePaths, t.Path)
		}
		d, ok := devices[t.DeviceID]
		if !ok {
			d = &DeviceCount{DeviceID: t.DeviceID, Hostname: t.Hostname, OS: t.OS}
			devices[t.DeviceID] = d
		}
		d.Files++
	}
	pv.Eligible = len(chosen)
	for _, d := range devices {
		pv.Devices = append(pv.Devices, *d)
	}
	sort.Slice(pv.Devices, func(i, j int) bool {
		if pv.Devices[i].Files != pv.Devices[j].Files {
			return pv.Devices[i].Files > pv.Devices[j].Files
		}
		return pv.Devices[i].Hostname < pv.Devices[j].Hostname
	})
	for why, n := range skipped {
		pv.Skipped = append(pv.Skipped, Skip{Reason: why, Files: n})
	}
	sort.Slice(pv.Skipped, func(i, j int) bool { return pv.Skipped[i].Reason < pv.Skipped[j].Reason })
	return pv, chosen, nil
}

// Result is what a run did.
type Result struct {
	Preview  Preview                   `json:"preview"`
	BatchID  uuid.UUID                 `json:"batch_id"`
	Status   string                    `json:"status"`
	Approval *store.ChangeApproval     `json:"approval,omitempty"`
	Actions  []store.RemediationAction `json:"actions"`
}

// Run performs a previewed run. p is the person asking; the caller has
// checked that they may.
func (s *Service) Run(ctx context.Context, p tenancy.Principal, req Request) (Result, error) {
	req.Reason = strings.TrimSpace(req.Reason)
	if len([]rune(req.Reason)) < 10 {
		return Result{}, ErrReason
	}
	pv, targets, err := s.Plan(ctx, p.TenantID, req)
	if err != nil {
		return Result{}, err
	}
	if pv.OverLimit {
		return Result{}, ErrTooMany
	}
	if pv.Eligible == 0 {
		return Result{}, ErrNothingToDo
	}
	if req.ExpectCount != pv.Eligible {
		return Result{}, ErrCountChanged
	}
	device := req.Action == store.RemediateEncrypt || req.Action == store.RemediateMove ||
		req.Action == store.RemediateQuarantine || req.Action == store.RemediateDelete
	if device && (s.signer == nil || !s.signer.Ready() || s.wake == nil) {
		return Result{}, ErrNotConfigured
	}
	if req.Action == store.RemediateDelete && s.approvals == nil {
		return Result{}, ErrApprovalNeeded
	}
	settings, err := s.db.GetRemediationSettings(ctx, p.TenantID)
	if err != nil {
		return Result{}, err
	}

	uid := p.UserID
	batch := store.RemediationBatch{
		ID: store.NewID(), Action: req.Action, Filter: req.Filter, TargetCount: len(targets),
		Reason: req.Reason, Status: store.BatchDispatched, RequestedBy: &uid,
	}
	if req.Label != "" {
		batch.Params, _ = json.Marshal(map[string]string{"label": req.Label})
	}
	status := store.RemediationQueued
	if req.Action == store.RemediateDelete {
		batch.Status, status = store.BatchPendingApproval, store.RemediationPendingApproval
	}
	actions := make([]store.RemediationAction, len(targets))
	for i, t := range targets {
		fid := t.ID
		params := map[string]string{}
		switch req.Action {
		case store.RemediateMove:
			params["dest_dir"] = settings.MoveDestFor(t.OS)
		case store.RemediateLabel:
			params["label"] = req.Label
		}
		raw, _ := json.Marshal(params)
		actions[i] = store.RemediationAction{
			ID: store.NewID(), BatchID: &batch.ID, FindingID: &fid, DeviceID: t.DeviceID, Path: t.Path,
			Label: t.Label, DataTypes: store.DataTypesOf(t.Finding), Action: req.Action, Params: raw,
			Status: status, Reason: req.Reason, RequestedBy: &uid,
		}
	}
	detail, _ := json.Marshal(map[string]any{
		"action": req.Action, "files": len(targets), "devices": len(pv.Devices), "reason": req.Reason,
		"filter": req.Filter, "batch_id": batch.ID.String(),
	})
	if err := s.db.CreateRemediation(ctx, p.TenantID, &batch, actions, &store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "discovery.remediate." + req.Action,
		TargetType: "remediation_batch", TargetID: batch.ID.String(), Detail: detail,
	}); err != nil {
		return Result{}, err
	}
	res := Result{Preview: pv, BatchID: batch.ID, Status: batch.Status}

	if req.Action == store.RemediateDelete {
		a, err := s.approvals.Request(ctx, p, store.ChangeActionDiscoveryDelete, DeleteParams{
			BatchID: batch.ID, Files: len(targets), Devices: len(pv.Devices), Sample: pv.SamplePaths,
		}, req.Reason)
		if err != nil {
			_ = s.db.SetBatchStatus(ctx, p.TenantID, batch.ID, store.BatchCancelled, store.RemediationCancelled)
			return Result{}, err
		}
		if err := s.db.SetBatchApproval(ctx, p.TenantID, batch.ID, a.ID); err != nil {
			return Result{}, err
		}
		res.Approval = &a
	} else {
		for i := range actions {
			s.dispatch(ctx, p.TenantID, &uid, &actions[i], targets[i], settings, "")
		}
	}
	res.Actions, err = s.db.ListRemediationActions(ctx, p.TenantID, store.RemediationListFilter{BatchID: &batch.ID, Limit: 1000}, s.now())
	return res, err
}

// DeleteParams are what a discovery.delete change approval carries: the
// batch, and what the approver is shown of it.
type DeleteParams struct {
	BatchID uuid.UUID `json:"batch_id"`
	Files   int       `json:"files"`
	Devices int       `json:"devices"`
	Sample  []string  `json:"sample"`
}

// ValidateDeleteParams is the change approval's Validate.
func ValidateDeleteParams(raw json.RawMessage) (DeleteParams, error) {
	var dp DeleteParams
	if err := json.Unmarshal(raw, &dp); err != nil || dp.BatchID == uuid.Nil || dp.Files < 1 {
		return DeleteParams{}, errors.New("a remediation batch and its file count are required")
	}
	return dp, nil
}

// dispatch sends one action to its device, or (for the owner and label
// actions) does it at once. A failure is recorded on the action; one file
// that cannot be dispatched does not stop the rest of a run.
func (s *Service) dispatch(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID, a *store.RemediationAction, f store.RemediationTarget, settings store.RemediationSettings, approvalID string) {
	fail := func(err error) {
		a.Status, a.Error = store.RemediationFailed, err.Error()
		if ferr := s.db.FinishRemediation(ctx, tenantID, a.ID, store.RemediationFailed, "", "", err.Error(), nil, nil); ferr != nil {
			s.log.Warn("remediation: could not record a failure", "action", a.ID, "err", ferr)
		}
	}
	switch a.Action {
	case store.RemediateNotifyOwner:
		if s.owners == nil {
			fail(errors.New("owner notification is not configured on this deployment"))
			return
		}
		t, _, err := s.owners.CreateCleanupTask(ctx, tenantID, f.Finding, store.CleanupEncrypt, by, true)
		if err != nil {
			fail(err)
			return
		}
		if t.DeadlineAt == nil {
			if err := s.db.SetCleanupDeadline(ctx, tenantID, t.ID, s.now().Add(time.Duration(settings.OwnerDeadlineDays)*24*time.Hour)); err != nil {
				fail(err)
				return
			}
		}
		if err := s.db.LinkRemediationCleanup(ctx, tenantID, a.ID, t.ID); err != nil {
			fail(err)
			return
		}
		errMsg := ""
		if t.NotifyError != "" {
			errMsg = "the task was opened but the owner could not be emailed: " + t.NotifyError
		}
		_ = s.db.FinishRemediation(ctx, tenantID, a.ID, store.RemediationDone, "", "", errMsg, nil, nil)
		a.Status = store.RemediationDone
		return

	case store.RemediateLabel:
		var params map[string]string
		_ = json.Unmarshal(a.Params, &params)
		payload, _ := json.Marshal(protocol.LabelPayload{Path: a.Path, Label: params["label"]})
		cmd, err := s.db.CreateCommand(ctx, tenantID, a.DeviceID, protocol.CommandKindLabel, payload, by)
		if err != nil {
			fail(err)
			return
		}
		s.queued(ctx, tenantID, a, cmd.ID, false)
		return
	}

	g := protocol.RemediationGrant{ActionID: a.ID.String(), Path: a.Path, ApprovalID: approvalID}
	switch a.Action {
	case store.RemediateEncrypt:
		g.Action = protocol.RemediateEncrypt
	case store.RemediateQuarantine:
		g.Action = protocol.RemediateQuarantine
	case store.RemediateMove:
		var params map[string]string
		_ = json.Unmarshal(a.Params, &params)
		g.Action, g.DestDir = protocol.RemediateMove, params["dest_dir"]
	case store.RemediateDelete:
		g.Action = protocol.RemediateDelete
	default:
		fail(ErrUnknownAction)
		return
	}
	s.sendGrant(ctx, tenantID, by, a, g, false, fail)
}

func (s *Service) sendGrant(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID, a *store.RemediationAction, g protocol.RemediationGrant, undo bool, fail func(error)) {
	if s.signer == nil || !s.signer.Ready() || s.wake == nil {
		fail(ErrNotConfigured)
		return
	}
	signed, err := s.signer.RemediationGrant(ctx, tenantID, a.DeviceID, g)
	if err != nil {
		fail(err)
		return
	}
	payload, err := json.Marshal(protocol.RemediatePayload{Grant: signed})
	if err != nil {
		fail(err)
		return
	}
	cmd, err := s.db.CreateCommand(ctx, tenantID, a.DeviceID, protocol.CommandKindRemediate, payload, by)
	if err != nil {
		fail(err)
		return
	}
	s.queued(ctx, tenantID, a, cmd.ID, undo)
}

func (s *Service) queued(ctx context.Context, tenantID uuid.UUID, a *store.RemediationAction, cmdID uuid.UUID, undo bool) {
	if err := s.db.SetRemediationCommand(ctx, tenantID, a.ID, cmdID, undo); err != nil {
		s.log.Warn("remediation: could not record the command", "action", a.ID, "err", err)
		return
	}
	a.CommandID = &cmdID
	a.Status = store.RemediationQueued
	if undo {
		a.Status = store.RemediationUndoQueued
	}
	if s.wake != nil {
		s.wake.Notify(tenantID, a.DeviceID)
	}
}

// DispatchApprovedDelete sends the deletes of a batch a second person
// approved. Each grant carries the approval's id; the batch's own rows, not a
// fresh query, are what is sent, so the approver approved exactly these files.
func (s *Service) DispatchApprovedDelete(ctx context.Context, approval store.ChangeApproval) error {
	dp, err := ValidateDeleteParams(approval.Params)
	if err != nil {
		return err
	}
	actions, err := s.db.ListRemediationActions(ctx, approval.TenantID, store.RemediationListFilter{
		BatchID: &dp.BatchID, Status: store.RemediationPendingApproval, Limit: 1000,
	}, s.now())
	if err != nil {
		return err
	}
	if len(actions) != dp.Files {
		return fmt.Errorf("the batch has %d files waiting, the approval was for %d", len(actions), dp.Files)
	}
	requester := approval.RequestedBy
	var failed int
	for i := range actions {
		a := &actions[i]
		if a.Action != store.RemediateDelete {
			continue
		}
		s.sendGrant(ctx, approval.TenantID, &requester, a, protocol.RemediationGrant{
			ActionID: a.ID.String(), Action: protocol.RemediateDelete, Path: a.Path, ApprovalID: approval.ID.String(),
		}, false, func(err error) {
			failed++
			_ = s.db.FinishRemediation(ctx, approval.TenantID, a.ID, store.RemediationFailed, "", "", err.Error(), nil, nil)
		})
	}
	if failed == len(actions) {
		return errors.New("no delete could be sent to its device")
	}
	return nil
}

// Undo puts a done move or quarantine back, inside its window.
func (s *Service) Undo(ctx context.Context, p tenancy.Principal, id uuid.UUID, reason string) (store.RemediationAction, error) {
	if len([]rune(strings.TrimSpace(reason))) < 10 {
		return store.RemediationAction{}, ErrReason
	}
	a, err := s.db.GetRemediationAction(ctx, p.TenantID, id, s.now())
	if err != nil {
		return a, err
	}
	if !a.Undoable {
		return a, ErrNotUndoable
	}
	g := protocol.RemediationGrant{ActionID: a.ID.String()}
	switch a.Action {
	case store.RemediateMove:
		var params map[string]string
		_ = json.Unmarshal(a.Params, &params)
		g.Action, g.Path, g.RestoreTo, g.DestDir = protocol.RemediateRestoreMove, a.ResultPath, a.Path, params["dest_dir"]
	case store.RemediateQuarantine:
		g.Action, g.Path, g.RestoreTo, g.QuarantineID = protocol.RemediateRestoreQuarantine, a.Path, a.Path, a.QuarantineID
	default:
		return a, ErrNotUndoable
	}
	var sendErr error
	uid := p.UserID
	s.sendGrant(ctx, p.TenantID, &uid, &a, g, true, func(err error) { sendErr = err })
	if sendErr != nil {
		return a, sendErr
	}
	if err := s.db.SetRemediationUndoneBy(ctx, p.TenantID, a.ID, p.UserID); err != nil {
		return a, err
	}
	return s.db.GetRemediationAction(ctx, p.TenantID, a.ID, s.now())
}

// Reconcile applies device answers to their actions and closes batches whose
// approval was refused. Cheap when there is nothing to do; called before the
// console reads history and by the sweep.
func (s *Service) Reconcile(ctx context.Context, tenantID uuid.UUID) error {
	answers, err := s.db.UnappliedRemediationAnswers(ctx, tenantID)
	if err != nil {
		return err
	}
	var settings store.RemediationSettings
	if len(answers) > 0 {
		if settings, err = s.db.GetRemediationSettings(ctx, tenantID); err != nil {
			return err
		}
	}
	for _, ans := range answers {
		var (
			out    protocol.RemediateResult
			status string
			until  *time.Time
		)
		if ans.Error == "" && len(ans.Result) > 0 {
			_ = json.Unmarshal(ans.Result, &out)
		}
		switch {
		case ans.Undo && ans.Error != "":
			status = store.RemediationUndoFailed
		case ans.Undo:
			status = store.RemediationUndone
		case ans.Error != "":
			status = store.RemediationFailed
		default:
			status = store.RemediationDone
			t := s.now().Add(time.Duration(settings.UndoDays) * 24 * time.Hour)
			until = &t
		}
		path := out.Path
		if ans.Undo {
			path = "" // keep where it had been moved to, for the record
		}
		if err := s.db.FinishRemediation(ctx, tenantID, ans.ActionID, status, path, out.QuarantineID, ans.Error, until, nil); err != nil {
			return err
		}
	}
	closed, err := s.db.BatchesWaitingOnClosedApprovals(ctx, tenantID)
	if err != nil {
		return err
	}
	for id, st := range closed {
		batch, actions := store.BatchDenied, store.RemediationDenied
		if st != store.ChangeStatusDenied {
			batch, actions = store.BatchCancelled, store.RemediationCancelled
		}
		if err := s.db.SetBatchStatus(ctx, tenantID, id, batch, actions); err != nil {
			return err
		}
	}
	return nil
}

// EscalateOverdue tells the administrators about owners who did not answer
// by their deadline. Each task is escalated once (store claims it).
func (s *Service) EscalateOverdue(ctx context.Context, tenantID uuid.UUID) (int, error) {
	tasks, err := s.db.ClaimOverdueCleanupTasks(ctx, tenantID, s.now())
	if err != nil || len(tasks) == 0 {
		return 0, err
	}
	who := "its owner"
	if len(tasks) == 1 && tasks[0].OwnerEmail != "" {
		who = tasks[0].OwnerEmail
	}
	body := fmt.Sprintf("%d sensitive file(s) were not dealt with by %s before the deadline. "+
		"Review them under Data, Clean-up tasks and remediate or follow up.", len(tasks), who)
	if s.notify != nil {
		// To the owners and administrators by name, not the whole workspace:
		// an employee-role account must not hear about other people's files.
		admins, err := s.db.ChangeApprovers(ctx, tenantID, false, uuid.Nil)
		if err != nil {
			return len(tasks), err
		}
		for i, id := range admins {
			id := id
			s.notify.Emit(ctx, tenantID, notify.CleanupOverdue, notify.Payload{
				Title: "A data owner did not answer in time", Body: body, Link: "/cleanup-tasks",
				Recipient: &id, SkipRoutes: i > 0,
			})
		}
	}
	return len(tasks), nil
}
