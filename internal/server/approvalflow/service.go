package approvalflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Errors a caller maps to HTTP statuses.
var (
	ErrNotPending       = errors.New("approvalflow: request is not pending")
	ErrSelfDecision     = errors.New("approvalflow: the requester cannot decide their own request")
	ErrExcluded         = errors.New("approvalflow: separation of duties: you may not decide this request")
	ErrEarlierStage     = errors.New("approvalflow: you approved an earlier stage; a later stage needs someone else")
	ErrMachine          = errors.New("approvalflow: a request is decided by a person signed in, not by an API token")
	ErrReasonRequired   = errors.New("approvalflow: a reason is required")
	ErrNoEmergency      = errors.New("approvalflow: this request type's policy does not allow emergency approval")
	ErrNotRequester     = errors.New("approvalflow: only the requester can do that")
	ErrNotResubmittable = errors.New("approvalflow: only a rejected, expired or cancelled request can be resubmitted")
	ErrWrongSource      = errors.New("approvalflow: this request is decided through its own page")
	ErrExpired          = errors.New("approvalflow: request has expired")
)

// Options configure a Service. Everything is optional.
type Options struct {
	Notify *notify.Service
	Log    *slog.Logger
	Now    func() time.Time
}

// Service keeps requests moving through their policies.
type Service struct {
	db      *store.DB
	notify  *notify.Service
	log     *slog.Logger
	now     func() time.Time
	decided []func(ctx context.Context, r store.ApprovalFlowRequest)
}

// New builds a Service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{db: db, notify: opt.Notify, log: opt.Log, now: opt.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// SetNotifier installs the notification service.
func (s *Service) SetNotifier(n *notify.Service) {
	if s != nil {
		s.notify = n
	}
}

// OnDecided registers a hook run after a request reaches a final status
// (approved, rejected, expired, cancelled, emergency approved) and the
// change has committed. Automation resumes waiting runs here, and the
// "approval decided" workflow trigger fires. Register before serving.
func (s *Service) OnDecided(f func(ctx context.Context, r store.ApprovalFlowRequest)) {
	if s != nil && f != nil {
		s.decided = append(s.decided, f)
	}
}

// ParsePolicy reads a stored definition. A stored policy that no longer
// validates is an error, never "no rule": failing open would let a bad row
// switch a workspace's approval chain off.
func ParsePolicy(requestType string, raw json.RawMessage, version int) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("approvalflow: stored policy for %s: %w", requestType, err)
	}
	p.RequestType, p.Version, p.Default = requestType, version, false
	if err := Validate(p); err != nil {
		return Policy{}, fmt.Errorf("approvalflow: stored policy for %s: %w", requestType, err)
	}
	return p, nil
}

// PolicyTx is the policy in force for a type: the saved one, or the default.
func PolicyTx(ctx context.Context, tx pgx.Tx, requestType string) (Policy, error) {
	row, found, err := store.ApprovalPolicyTx(ctx, tx, requestType)
	if err != nil {
		return Policy{}, err
	}
	if !found {
		return DefaultPolicy(requestType), nil
	}
	return ParsePolicy(requestType, row.Definition, row.Version)
}

// Policies is the policy in force for every type.
func (s *Service) Policies(ctx context.Context, tenantID uuid.UUID) ([]Policy, error) {
	rows, err := s.db.ListApprovalPolicies(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	saved := map[string]store.ApprovalPolicyRow{}
	for _, r := range rows {
		saved[r.RequestType] = r
	}
	out := make([]Policy, 0, len(Types))
	for _, t := range Types {
		r, ok := saved[t]
		if !ok {
			out = append(out, DefaultPolicy(t))
			continue
		}
		p, err := ParsePolicy(t, r.Definition, r.Version)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func snapshot(p Policy) json.RawMessage {
	p.Version, p.Default = 0, false
	b, _ := json.Marshal(p)
	return b
}

// requestPolicy reads the policy copied onto a request when it was filed.
func requestPolicy(r store.ApprovalFlowRequest) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(r.Policy, &p); err != nil {
		return Policy{}, fmt.Errorf("approvalflow: request %s policy: %w", r.ID, err)
	}
	p.RequestType, p.Version = r.RequestType, r.PolicyVersion
	if err := Validate(p); err != nil {
		return Policy{}, fmt.Errorf("approvalflow: request %s policy: %w", r.ID, err)
	}
	return p, nil
}

// Open describes a new request.
type Open struct {
	RequestType    string
	Title          string
	Detail         map[string]any
	Reason         string
	RequestedBy    *uuid.UUID
	RequesterLabel string
	SourceKind     string
	SourceID       *uuid.UUID
	// ExcludedDeciders may not decide it (separation of duties), beyond
	// the requester.
	ExcludedDeciders []uuid.UUID
	RiskLevel        string
	RecoveryPlan     string
	// RequestedAt is when the source filed it (zero: now). The first
	// stage's SLA runs from it.
	RequestedAt time.Time
	// SourceWindow is the source flow's own expiry window (0 for none);
	// a policy's ExpiryHours overrides it.
	SourceWindow time.Duration
	// ExpiresAt, when set, is the source's own expiry, used as is.
	ExpiresAt *time.Time
	// PreviousID makes this a resubmission of that request.
	PreviousID *uuid.UUID
}

// OpenTx files a request inside the caller's transaction and records the
// "submitted" (or "resubmitted") event. It returns the row and the policy it
// runs under. Notices go out with Announce after the caller commits.
func (s *Service) OpenTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, o Open) (store.ApprovalFlowRequest, Policy, error) {
	if !ValidType(o.RequestType) {
		return store.ApprovalFlowRequest{}, Policy{}, fmt.Errorf("%w: unknown request type %q", ErrInvalidPolicy, o.RequestType)
	}
	pol, err := PolicyTx(ctx, tx, o.RequestType)
	if err != nil {
		return store.ApprovalFlowRequest{}, Policy{}, err
	}
	now := s.now()
	at := o.RequestedAt
	if at.IsZero() {
		at = now
	}
	detail, err := json.Marshal(o.Detail)
	if err != nil || o.Detail == nil {
		detail = json.RawMessage(`{}`)
	}
	title := strings.TrimSpace(o.Title)
	if title == "" {
		title = TypeLabel(o.RequestType)
	}
	if len(title) > 300 {
		title = title[:300]
	}
	kind := o.SourceKind
	if kind == "" {
		kind = store.FlowSourceNative
	}
	r := store.ApprovalFlowRequest{
		TenantID: tenantID, ID: store.NewID(), RequestType: o.RequestType, Title: title,
		Detail: detail, Reason: strings.TrimSpace(o.Reason), RequestedBy: o.RequestedBy,
		RequesterLabel: o.RequesterLabel, RequestedAt: at, Status: store.FlowPending,
		Policy: snapshot(pol), PolicyVersion: pol.Version, StageEnteredAt: at, EscalatedStage: -1,
		SourceKind: kind, SourceID: o.SourceID, ExcludedDeciders: o.ExcludedDeciders,
		RiskLevel: o.RiskLevel, RecoveryPlan: o.RecoveryPlan, Version: 1,
	}
	r.RootID = r.ID
	if o.ExpiresAt != nil {
		r.ExpiresAt = o.ExpiresAt
	} else {
		exp := at.Add(pol.Expiry(o.SourceWindow))
		r.ExpiresAt = &exp
	}
	event := "submitted"
	if o.PreviousID != nil {
		prev, err := store.LockApprovalFlowTx(ctx, tx, *o.PreviousID)
		if err != nil {
			return store.ApprovalFlowRequest{}, Policy{}, err
		}
		switch prev.Status {
		case store.FlowRejected, store.FlowExpired, store.FlowCancelled:
		default:
			return store.ApprovalFlowRequest{}, Policy{}, ErrNotResubmittable
		}
		if prev.RequestType != o.RequestType {
			return store.ApprovalFlowRequest{}, Policy{}, ErrNotResubmittable
		}
		r.Version, r.PreviousID, r.RootID = prev.Version+1, &prev.ID, prev.RootID
		event = "resubmitted"
	}
	if err := store.InsertApprovalFlowTx(ctx, tx, r); err != nil {
		return store.ApprovalFlowRequest{}, Policy{}, err
	}
	d, _ := json.Marshal(map[string]any{"policy_version": pol.Version, "stages": len(pol.Stages), "source": kind})
	if err := store.InsertApprovalFlowEventTx(ctx, tx, tenantID, store.ApprovalFlowEvent{
		RequestID: r.ID, At: now, Kind: event, ActorID: o.RequestedBy, Note: r.Reason, Detail: d,
	}); err != nil {
		return store.ApprovalFlowRequest{}, Policy{}, err
	}
	return r, pol, nil
}

// Outcome is what one step did.
type Outcome struct {
	Request store.ApprovalFlowRequest
	// Final: the request reached a final status (or, from Advance, the
	// step would complete it and the source must now apply its decision).
	Final bool
	// StageMoved: the request moved to its next stage, whose approvers
	// should be told.
	StageMoved bool
	// Legacy: the source row has no engine row (filed before 0520); the
	// source's own rule applies alone.
	Legacy bool
	// Stages is how many stages the policy has.
	Stages int
}

// sourceAdmits is what ApproverSource means for a request's source.
func sourceAdmits(kind string, fp store.FlowPerson) bool {
	switch kind {
	case store.FlowSourceChange, store.FlowSourceEndpoint:
		return true
	}
	return fp.Role == "owner" || fp.Role == "admin"
}

func personOf(fp store.FlowPerson, kind string) Person {
	return Person{
		UserID: fp.UserID, Email: fp.Email, Role: fp.Role, Department: fp.Department,
		Groups: fp.Groups, SourceAdmits: sourceAdmits(kind, fp),
	}
}

// stageApprovals reads who has approved which stage from the history.
func stageApprovals(events []store.ApprovalFlowEvent) map[int][]Approval {
	out := map[int][]Approval{}
	for _, e := range events {
		if e.Kind != "stage_approved" || e.ActorID == nil {
			continue
		}
		var d struct {
			Slot      int  `json:"slot"`
			Escalated bool `json:"escalated"`
		}
		_ = json.Unmarshal(e.Detail, &d)
		out[e.Stage] = append(out[e.Stage], Approval{UserID: *e.ActorID, Slot: d.Slot, Escalated: d.Escalated})
	}
	return out
}

// checkDecider applies the rules every decision shares: a person, not the
// requester, not excluded, not someone who approved an earlier stage.
func checkDecider(r store.ApprovalFlowRequest, fp store.FlowPerson, done map[int][]Approval) error {
	if fp.IsServiceAccount || fp.Disabled {
		return ErrMachine
	}
	if r.RequestedBy != nil && *r.RequestedBy == fp.UserID {
		return ErrSelfDecision
	}
	for _, x := range r.ExcludedDeciders {
		if x == fp.UserID {
			return ErrExcluded
		}
	}
	for st, as := range done {
		if st >= r.CurrentStage {
			continue
		}
		for _, a := range as {
			if a.UserID == fp.UserID {
				return ErrEarlierStage
			}
		}
	}
	return nil
}

// stepTx validates a decision on a locked pending request and records any
// progress short of the end: a stage approval that does not finish the
// last stage. It reports final when the decision ends the request (a
// rejection, the last stage completed, or the emergency holder deciding);
// the caller then records the end with finishTx -- or, for a source flow,
// applies its own decision first.
func (s *Service) stepTx(ctx context.Context, tx pgx.Tx, r *store.ApprovalFlowRequest, fp store.FlowPerson, approve bool, note string, outcome *Outcome) (final bool, err error) {
	if r.Status != store.FlowPending {
		return false, ErrNotPending
	}
	pol, err := requestPolicy(*r)
	if err != nil {
		return false, err
	}
	outcome.Stages = len(pol.Stages)
	events, err := store.ApprovalFlowEventsTx(ctx, tx, r.ID)
	if err != nil {
		return false, err
	}
	done := stageApprovals(events)
	if err := checkDecider(*r, fp, done); err != nil {
		return false, err
	}
	if r.EmergencyBy != nil && *r.EmergencyBy == fp.UserID {
		return true, nil
	}
	if r.CurrentStage >= len(pol.Stages) {
		return true, nil
	}
	stage := pol.Stages[r.CurrentStage]
	person := personOf(fp, r.SourceKind)
	escalationOpen := r.EscalatedStage == r.CurrentStage
	if !approve {
		if !stage.Covers(person, escalationOpen) {
			return false, ErrNotEligible
		}
		return true, nil
	}
	got := done[r.CurrentStage]
	a, err := stage.Place(person, got, escalationOpen)
	if err != nil {
		return false, err
	}
	now := s.now()
	last := r.CurrentStage == len(pol.Stages)-1
	if last && stage.Satisfied(append(append([]Approval{}, got...), a)) {
		return true, nil
	}
	d, _ := json.Marshal(map[string]any{"slot": a.Slot, "escalated": a.Escalated})
	uid := fp.UserID
	if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
		RequestID: r.ID, At: now, Kind: "stage_approved", Stage: r.CurrentStage,
		ActorID: &uid, ActorEmail: fp.Email, Note: note, Detail: d,
	}); err != nil {
		return false, err
	}
	if stage.Satisfied(append(append([]Approval{}, got...), a)) {
		if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
			RequestID: r.ID, At: now, Kind: "stage_completed", Stage: r.CurrentStage,
		}); err != nil {
			return false, err
		}
		r.CurrentStage++
		r.StageEnteredAt, r.LastReminderAt = now, nil
		outcome.StageMoved = true
	}
	if err := store.UpdateApprovalFlowTx(ctx, tx, *r); err != nil {
		return false, err
	}
	if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
		TenantID: r.TenantID, ActorID: &uid, ActorEmail: fp.Email,
		Action: "approval.stage_approve", TargetType: "approval_request", TargetID: r.ID.String(),
		Detail: mustJSON(map[string]any{
			"request_type": r.RequestType, "stage": a.Slot, "stage_index": r.CurrentStage,
			"source": r.SourceKind, "escalated": a.Escalated, "note": note,
		}),
	}); err != nil {
		return false, err
	}
	return false, nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// rejectionFallback is the reason a source flow's deny records when its
// decider gave none: the source flows never required one, and keeping
// their behaviour means not starting to now. A native rejection must say
// why (Decide).
const rejectionFallback = "Denied without a note"

// finishTx records the end of a request: the final approval (or emergency
// approval) or the rejection.
func (s *Service) finishTx(ctx context.Context, tx pgx.Tx, r *store.ApprovalFlowRequest, fp store.FlowPerson, approve bool, note string) error {
	now := s.now()
	uid := fp.UserID
	if approve {
		r.Status = store.FlowApproved
		if r.EmergencyBy != nil && *r.EmergencyBy == fp.UserID {
			r.Status = store.FlowEmergencyApproved
		} else {
			d, _ := json.Marshal(map[string]any{"slot": 0, "final": true})
			if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
				RequestID: r.ID, At: now, Kind: "stage_approved", Stage: r.CurrentStage,
				ActorID: &uid, ActorEmail: fp.Email, Note: note, Detail: d,
			}); err != nil {
				return err
			}
		}
	} else {
		r.Status = store.FlowRejected
		r.RejectionReason = strings.TrimSpace(note)
		if r.RejectionReason == "" {
			r.RejectionReason = rejectionFallback
		}
	}
	r.DecidedBy, r.DecidedAt = &uid, &now
	kind := "approved"
	if !approve {
		kind = "rejected"
	}
	if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
		RequestID: r.ID, At: now, Kind: kind, Stage: r.CurrentStage,
		ActorID: &uid, ActorEmail: fp.Email, Note: note,
	}); err != nil {
		return err
	}
	return store.UpdateApprovalFlowTx(ctx, tx, *r)
}

// closeTx ends a request without a decision (expired, cancelled, or a
// source row that ended some other way).
func (s *Service) closeTx(ctx context.Context, tx pgx.Tx, r *store.ApprovalFlowRequest, status string, actor *uuid.UUID, actorEmail, note string) error {
	now := s.now()
	r.Status = status
	if status == store.FlowRejected && r.RejectionReason == "" {
		r.RejectionReason = rejectionFallback
	}
	if (status == store.FlowApproved || status == store.FlowRejected) && actor != nil &&
		(r.RequestedBy == nil || *actor != *r.RequestedBy) {
		r.DecidedBy, r.DecidedAt = actor, &now
	}
	kind := map[string]string{
		store.FlowExpired: "expired", store.FlowCancelled: "cancelled",
		store.FlowApproved: "approved", store.FlowRejected: "rejected",
	}[status]
	if kind == "" {
		return fmt.Errorf("approvalflow: cannot close with status %q", status)
	}
	if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
		RequestID: r.ID, At: now, Kind: kind, Stage: r.CurrentStage, ActorID: actor, ActorEmail: actorEmail, Note: note,
	}); err != nil {
		return err
	}
	return store.UpdateApprovalFlowTx(ctx, tx, *r)
}

// SourceDecideTx runs a source flow's decision through the engine inside
// the source's own transaction, so the stage step, the source's change and
// both audit rows commit or roll back together. Final means the source
// applies its decision now; otherwise the source request stays pending,
// waiting for the next approval or stage.
func (s *Service) SourceDecideTx(ctx context.Context, tx pgx.Tx, kind string, sourceID, deciderID uuid.UUID, approve bool, note string) (Outcome, error) {
	r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, kind, sourceID)
	if err != nil {
		return Outcome{}, err
	}
	if !found {
		return Outcome{Final: true, Legacy: true}, nil
	}
	fp, err := store.FlowPersonTx(ctx, tx, deciderID)
	if err != nil {
		return Outcome{}, err
	}
	var out Outcome
	final, err := s.stepTx(ctx, tx, &r, fp, approve, note, &out)
	if err != nil {
		return Outcome{}, err
	}
	if final {
		if err := s.finishTx(ctx, tx, &r, fp, approve, note); err != nil {
			return Outcome{}, err
		}
	}
	out.Request, out.Final = r, final
	return out, nil
}

// SourceCloseTx mirrors a source row ending without a decision through the
// engine (a change request cancelled or expired). No engine row: nothing.
func (s *Service) SourceCloseTx(ctx context.Context, tx pgx.Tx, kind string, sourceID uuid.UUID, status string, actor *uuid.UUID, actorEmail string) error {
	r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, kind, sourceID)
	if err != nil || !found || r.Status != store.FlowPending {
		return err
	}
	return s.closeTx(ctx, tx, &r, status, actor, actorEmail, "")
}

// EndpointAdvance is SourceDecideTx for a source whose decision runs in a
// transaction of its own (an endpoint request, whose exception grant has its
// own atomic write). It locks or creates the engine row and records any
// stage progress. When it reports Final, nothing final is recorded yet: the
// caller applies its decision and then calls SourceFinish (an endpoint request with no engine row yet gets one here), so a refused or
// failed source decision leaves the engine row pending too.
func (s *Service) EndpointAdvance(ctx context.Context, tenantID, sourceID, deciderID uuid.UUID, approve bool, note string) (Outcome, error) {
	var out Outcome
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, store.FlowSourceEndpoint, sourceID)
		if err != nil {
			return err
		}
		if !found {
			ensure, err := s.EnsureEndpointTx(ctx, tx, tenantID, sourceID)
			if err != nil {
				return err
			}
			if r, _, err = s.OpenTx(ctx, tx, tenantID, ensure); err != nil {
				return err
			}
		}
		fp, err := store.FlowPersonTx(ctx, tx, deciderID)
		if err != nil {
			return err
		}
		final, err := s.stepTx(ctx, tx, &r, fp, approve, note, &out)
		if err != nil {
			return err
		}
		out.Request, out.Final = r, final
		return nil
	})
	return out, err
}

// SourceFinish records the end of a source request after the source has
// applied its decision. A row that is no longer pending is left alone.
func (s *Service) SourceFinish(ctx context.Context, tenantID uuid.UUID, kind string, sourceID, deciderID uuid.UUID, approve bool, note string) (Outcome, error) {
	var out Outcome
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, kind, sourceID)
		if err != nil || !found || r.Status != store.FlowPending {
			return err
		}
		fp, err := store.FlowPersonTx(ctx, tx, deciderID)
		if err != nil {
			return err
		}
		if err := s.finishTx(ctx, tx, &r, fp, approve, note); err != nil {
			return err
		}
		out.Request, out.Final = r, true
		return nil
	})
	return out, err
}

// Announce sends what a committed step owes: the next stage's approvers are
// told it is their turn, and a final status runs the OnDecided hooks.
func (s *Service) Announce(ctx context.Context, o Outcome) {
	if s == nil || o.Legacy || o.Request.ID == uuid.Nil {
		return
	}
	r := o.Request
	if r.Status == store.FlowPending {
		if o.StageMoved {
			s.tellStage(ctx, r, notify.ApprovalWaiting, "")
		}
		return
	}
	for _, f := range s.decided {
		f(ctx, r)
	}
}

// Submit files a native request (one with no source flow of its own):
// temporary access, a driver, firmware, and so on. Audited in the same
// transaction; the first stage's approvers are told.
func (s *Service) Submit(ctx context.Context, p tenancy.Principal, o Open) (store.ApprovalFlowRequest, error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		// A token may file a request; the minter is then the requester, so
		// they cannot decide it either.
		if p.TokenMintedBy != uuid.Nil {
			o.ExcludedDeciders = append(o.ExcludedDeciders, p.TokenMintedBy)
		}
	}
	if len(strings.TrimSpace(o.Reason)) < 10 {
		return store.ApprovalFlowRequest{}, ErrReasonRequired
	}
	uid := p.UserID
	o.RequestedBy, o.SourceKind, o.SourceID = &uid, store.FlowSourceNative, nil
	var r store.ApprovalFlowRequest
	err := s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if r, _, err = s.OpenTx(ctx, tx, p.TenantID, o); err != nil {
			return err
		}
		action := "approval.submit"
		if o.PreviousID != nil {
			action = "approval.resubmit"
		}
		_, err = s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
			Action: action, TargetType: "approval_request", TargetID: r.ID.String(),
			Detail: mustJSON(map[string]any{"request_type": r.RequestType, "title": r.Title, "reason": r.Reason,
				"version": r.Version, "previous_id": r.PreviousID}),
		})
		return err
	})
	if err != nil {
		return store.ApprovalFlowRequest{}, err
	}
	s.tellStage(ctx, r, notify.ApprovalWaiting, p.Email)
	return r, nil
}

// SubmitSystem files a request on behalf of the system (an automation run
// waiting for approval of an R3/R4 action). requestedBy may be nil.
func (s *Service) SubmitSystem(ctx context.Context, tenantID uuid.UUID, o Open) (store.ApprovalFlowRequest, error) {
	if o.SourceKind == "" {
		o.SourceKind = store.FlowSourceAutomation
	}
	var r store.ApprovalFlowRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if r, _, err = s.OpenTx(ctx, tx, tenantID, o); err != nil {
			return err
		}
		_, err = s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: tenantID, ActorEmail: "system",
			Action: "approval.submit", TargetType: "approval_request", TargetID: r.ID.String(),
			Detail: mustJSON(map[string]any{"request_type": r.RequestType, "title": r.Title,
				"risk_level": r.RiskLevel, "source": r.SourceKind}),
		})
		return err
	})
	if err != nil {
		return store.ApprovalFlowRequest{}, err
	}
	s.tellStage(ctx, r, notify.ApprovalWaiting, "")
	return r, nil
}

// Decide approves or rejects a native or automation request. A request
// that came from a change or an endpoint is decided through its own page,
// which carries that flow's permission and step-up checks (ErrWrongSource).
// A rejection needs a reason.
func (s *Service) Decide(ctx context.Context, p tenancy.Principal, id uuid.UUID, approve bool, note string) (Outcome, error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		return Outcome{}, ErrMachine
	}
	note = strings.TrimSpace(note)
	if !approve && len(note) < 3 {
		return Outcome{}, ErrReasonRequired
	}
	var (
		out     Outcome
		expired bool
	)
	err := s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := store.LockApprovalFlowTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.SourceKind != store.FlowSourceNative && r.SourceKind != store.FlowSourceAutomation {
			return ErrWrongSource
		}
		if r.Status == store.FlowPending && r.ExpiresAt != nil && !s.now().Before(*r.ExpiresAt) {
			uid := p.UserID
			if err := s.closeTx(ctx, tx, &r, store.FlowExpired, &uid, p.Email, ""); err != nil {
				return err
			}
			out.Request, out.Final, expired = r, true, true
			return nil
		}
		fp, err := store.FlowPersonTx(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		final, err := s.stepTx(ctx, tx, &r, fp, approve, note, &out)
		if err != nil {
			return err
		}
		if final {
			if err := s.finishTx(ctx, tx, &r, fp, approve, note); err != nil {
				return err
			}
			uid := p.UserID
			action := "approval.approve"
			if !approve {
				action = "approval.reject"
			}
			if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
				TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
				Action: action, TargetType: "approval_request", TargetID: r.ID.String(),
				Detail: mustJSON(map[string]any{"request_type": r.RequestType, "status": r.Status,
					"requested_by": r.RequestedByEmail, "note": note, "source": r.SourceKind}),
			}); err != nil {
				return err
			}
		}
		out.Request, out.Final = r, final
		return nil
	})
	if err != nil {
		return Outcome{}, err
	}
	s.Announce(ctx, out)
	if expired {
		return out, ErrExpired
	}
	return out, nil
}

// Cancel withdraws a pending native request. Only the requester may.
func (s *Service) Cancel(ctx context.Context, p tenancy.Principal, id uuid.UUID) (store.ApprovalFlowRequest, error) {
	var out Outcome
	err := s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := store.LockApprovalFlowTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.SourceKind != store.FlowSourceNative {
			return ErrWrongSource
		}
		if r.RequestedBy == nil || *r.RequestedBy != p.UserID {
			return ErrNotRequester
		}
		if r.Status != store.FlowPending {
			return ErrNotPending
		}
		uid := p.UserID
		if err := s.closeTx(ctx, tx, &r, store.FlowCancelled, &uid, p.Email, ""); err != nil {
			return err
		}
		if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
			Action: "approval.cancel", TargetType: "approval_request", TargetID: r.ID.String(),
			Detail: mustJSON(map[string]any{"request_type": r.RequestType}),
		}); err != nil {
			return err
		}
		out = Outcome{Request: r, Final: true}
		return nil
	})
	if err != nil {
		return store.ApprovalFlowRequest{}, err
	}
	s.Announce(ctx, out)
	return out.Request, nil
}

// Resubmit files a new version of a rejected, expired or cancelled native
// request, linked to the old one. Only its requester may.
func (s *Service) Resubmit(ctx context.Context, p tenancy.Principal, id uuid.UUID, reason string, detail map[string]any) (store.ApprovalFlowRequest, error) {
	old, err := s.Get(ctx, p.TenantID, id)
	if err != nil {
		return store.ApprovalFlowRequest{}, err
	}
	if old.SourceKind != store.FlowSourceNative {
		return store.ApprovalFlowRequest{}, ErrWrongSource
	}
	if old.RequestedBy == nil || *old.RequestedBy != p.UserID {
		return store.ApprovalFlowRequest{}, ErrNotRequester
	}
	if detail == nil {
		_ = json.Unmarshal(old.Detail, &detail)
	}
	prev := old.ID
	return s.Submit(ctx, p, Open{
		RequestType: old.RequestType, Title: old.Title, Detail: detail, Reason: reason,
		RiskLevel: old.RiskLevel, RecoveryPlan: old.RecoveryPlan, PreviousID: &prev,
	})
}

// Emergency takes the emergency override on a pending request: allowed
// only where its policy says so, only by an owner, never by the requester
// or someone excluded, and only with a reason of MinEmergencyNote
// characters. It is audited as such and every owner and admin is told.
//
// A native or automation request is approved there and then. A change or
// an endpoint request is marked: the person who took the override then
// decides it through its own page, whose permission and step-up checks
// still apply, and their approval completes every remaining stage
// (needsSourceDecision).
func (s *Service) Emergency(ctx context.Context, p tenancy.Principal, id uuid.UUID, reason string) (out Outcome, needsSourceDecision bool, err error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		return Outcome{}, false, ErrMachine
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < MinEmergencyNote {
		return Outcome{}, false, fmt.Errorf("%w: an emergency approval needs a reason of at least %d characters", ErrReasonRequired, MinEmergencyNote)
	}
	err = s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := store.LockApprovalFlowTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.Status != store.FlowPending {
			return ErrNotPending
		}
		pol, err := requestPolicy(r)
		if err != nil {
			return err
		}
		if !pol.AllowEmergency {
			return ErrNoEmergency
		}
		fp, err := store.FlowPersonTx(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if err := checkDecider(r, fp, nil); err != nil {
			return err
		}
		if fp.Role != "owner" {
			return fmt.Errorf("%w: only an owner can take an emergency approval", ErrNotEligible)
		}
		now := s.now()
		uid := p.UserID
		r.EmergencyBy, r.EmergencyAt, r.EmergencyReason = &uid, &now, reason
		if err := store.InsertApprovalFlowEventTx(ctx, tx, p.TenantID, store.ApprovalFlowEvent{
			RequestID: r.ID, At: now, Kind: "emergency", Stage: r.CurrentStage,
			ActorID: &uid, ActorEmail: p.Email, Note: reason,
			Detail: mustJSON(map[string]any{"skipped_stages": len(pol.Stages) - r.CurrentStage}),
		}); err != nil {
			return err
		}
		native := r.SourceKind == store.FlowSourceNative || r.SourceKind == store.FlowSourceAutomation
		if native {
			r.Status, r.DecidedBy, r.DecidedAt = store.FlowEmergencyApproved, &uid, &now
			if err := store.InsertApprovalFlowEventTx(ctx, tx, p.TenantID, store.ApprovalFlowEvent{
				RequestID: r.ID, At: now, Kind: "approved", Stage: r.CurrentStage,
				ActorID: &uid, ActorEmail: p.Email, Note: "Emergency approval",
			}); err != nil {
				return err
			}
		}
		if err := store.UpdateApprovalFlowTx(ctx, tx, r); err != nil {
			return err
		}
		if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
			Action: "approval.emergency_override", TargetType: "approval_request", TargetID: r.ID.String(),
			Detail: mustJSON(map[string]any{
				"request_type": r.RequestType, "title": r.Title, "requested_by": r.RequestedByEmail,
				"reason": reason, "stage": r.CurrentStage, "stages": len(pol.Stages),
				"source": r.SourceKind, "emergency": true,
				"elevation_grant": nonNil(p.ElevationGrantID),
			}),
		}); err != nil {
			return err
		}
		out = Outcome{Request: r, Final: native, Stages: len(pol.Stages)}
		needsSourceDecision = !native
		return nil
	})
	if err != nil {
		return Outcome{}, false, err
	}
	s.tellEveryone(ctx, out.Request, p.Email, reason)
	if out.Final {
		s.Announce(ctx, out)
	}
	return out, needsSourceDecision, nil
}

func nonNil(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id.String()
}

// Get reads one request.
func (s *Service) Get(ctx context.Context, tenantID, id uuid.UUID) (store.ApprovalFlowRequest, error) {
	var r store.ApprovalFlowRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = store.GetApprovalFlowTx(ctx, tx, id)
		return err
	})
	return r, err
}

// View is a request with its history, versions and stage progress.
type View struct {
	store.ApprovalFlowRequest
	PolicyView Policy                    `json:"policy_view"`
	Stages     []StageProgress           `json:"stages"`
	Events     []store.ApprovalFlowEvent `json:"events,omitempty"`
	Versions   []VersionRef              `json:"versions,omitempty"`
	// WaitingForYou: the caller could approve the current stage.
	WaitingForYou bool `json:"waiting_for_you"`
	// WhyNot is why the caller cannot, when they cannot.
	WhyNot string `json:"why_not,omitempty"`
	// Overdue and Deadline describe the current stage's SLA.
	Overdue  bool       `json:"overdue"`
	Deadline *time.Time `json:"deadline,omitempty"`
}

// StageProgress is one stage as the inbox draws it.
type StageProgress struct {
	Name      string   `json:"name"`
	Mode      string   `json:"mode"`
	Need      int      `json:"need"`
	Have      int      `json:"have"`
	State     string   `json:"state"` // done, current, waiting, skipped
	Approvers []string `json:"approvers"`
	By        []string `json:"by,omitempty"`
	SLAHours  int      `json:"sla_hours,omitempty"`
	Escalate  string   `json:"escalate_to,omitempty"`
}

// VersionRef is one version of a resubmitted request.
type VersionRef struct {
	ID      uuid.UUID `json:"id"`
	Version int       `json:"version"`
	Status  string    `json:"status"`
	At      time.Time `json:"requested_at"`
}

// Describe builds the view of r for viewer, with its history when full.
func (s *Service) Describe(ctx context.Context, tenantID uuid.UUID, r store.ApprovalFlowRequest, viewer uuid.UUID, full bool) (View, error) {
	v := View{ApprovalFlowRequest: r}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		pol, err := requestPolicy(r)
		if err != nil {
			return err
		}
		v.PolicyView = pol
		events, err := store.ApprovalFlowEventsTx(ctx, tx, r.ID)
		if err != nil {
			return err
		}
		done := stageApprovals(events)
		emails := map[uuid.UUID]string{}
		for _, e := range events {
			if e.ActorID != nil {
				emails[*e.ActorID] = e.ActorEmail
			}
		}
		for i, st := range pol.Stages {
			sp := StageProgress{Name: st.Name, Mode: st.Mode, Need: st.Need(), SLAHours: st.SLAHours}
			if sp.Name == "" {
				sp.Name = fmt.Sprintf("Stage %d", i+1)
			}
			for _, a := range st.Approvers {
				sp.Approvers = append(sp.Approvers, a.String())
			}
			if st.EscalateTo != nil {
				sp.Escalate = st.EscalateTo.String()
			}
			for _, a := range done[i] {
				sp.By = append(sp.By, emails[a.UserID])
			}
			sp.Have = len(done[i])
			switch {
			case i < r.CurrentStage || (r.Status == store.FlowApproved && i == r.CurrentStage):
				sp.State = "done"
			case r.Status == store.FlowEmergencyApproved && i >= r.CurrentStage:
				sp.State = "skipped"
			case i == r.CurrentStage && r.Status == store.FlowPending:
				sp.State = "current"
			default:
				sp.State = "waiting"
			}
			v.Stages = append(v.Stages, sp)
		}
		if r.Status == store.FlowPending && r.CurrentStage < len(pol.Stages) {
			st := pol.Stages[r.CurrentStage]
			if d, ok := st.Deadline(r.StageEnteredAt); ok {
				v.Deadline = &d
				v.Overdue = !s.now().Before(d)
			}
			if viewer != uuid.Nil {
				fp, err := store.FlowPersonTx(ctx, tx, viewer)
				if err == nil {
					if err := checkDecider(r, fp, done); err != nil {
						v.WhyNot = strings.TrimPrefix(err.Error(), "approvalflow: ")
					} else if r.EmergencyBy != nil && *r.EmergencyBy == viewer {
						v.WaitingForYou = true
					} else if _, err := st.Place(personOf(fp, r.SourceKind), done[r.CurrentStage], r.EscalatedStage == r.CurrentStage); err != nil {
						v.WhyNot = strings.TrimPrefix(err.Error(), "approvalflow: ")
					} else {
						v.WaitingForYou = true
					}
				}
			}
		}
		if full {
			v.Events = events
			chain, err := store.ApprovalFlowChainTx(ctx, tx, r.RootID)
			if err != nil {
				return err
			}
			for _, c := range chain {
				v.Versions = append(v.Versions, VersionRef{ID: c.ID, Version: c.Version, Status: c.Status, At: c.RequestedAt})
			}
		}
		return nil
	})
	return v, err
}

// stageRecipientsTx lists who may approve the current stage and has not yet:
// every person its approver entries cover, minus the requester, the
// excluded, earlier-stage approvers and those who already approved it.
// escalation lists the escalation approver instead.
func stageRecipientsTx(ctx context.Context, tx pgx.Tx, r store.ApprovalFlowRequest, escalation bool) ([]uuid.UUID, error) {
	pol, err := requestPolicy(r)
	if err != nil || r.CurrentStage >= len(pol.Stages) {
		return nil, err
	}
	st := pol.Stages[r.CurrentStage]
	events, err := store.ApprovalFlowEventsTx(ctx, tx, r.ID)
	if err != nil {
		return nil, err
	}
	skip := append([]uuid.UUID{}, r.ExcludedDeciders...)
	if r.RequestedBy != nil {
		skip = append(skip, *r.RequestedBy)
	}
	for _, as := range stageApprovals(events) {
		for _, a := range as {
			skip = append(skip, a.UserID)
		}
	}
	entries := st.Approvers
	if escalation {
		if st.EscalateTo == nil {
			return nil, nil
		}
		entries = []Approver{*st.EscalateTo}
	}
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for _, a := range entries {
		ids, err := store.FlowApproverUsersTx(ctx, tx, a.Kind, a.Value, skip)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// tellStage notifies the current stage's approvers. A request whose
// source flow already sends its own "waiting for you" notice (a change or
// an endpoint request) is told only from its second stage on, so the
// default policy sends nothing new.
func (s *Service) tellStage(ctx context.Context, r store.ApprovalFlowRequest, kind notify.Kind, by string) {
	if s.notify == nil || r.Status != store.FlowPending {
		return
	}
	if kind == notify.ApprovalWaiting && r.CurrentStage == 0 &&
		(r.SourceKind == store.FlowSourceChange || r.SourceKind == store.FlowSourceEndpoint) {
		return
	}
	var ids []uuid.UUID
	err := s.db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ids, err = stageRecipientsTx(ctx, tx, r, kind == notify.ApprovalEscalated)
		return err
	})
	if err != nil {
		s.log.Warn("approval: could not list stage approvers", "request", r.ID, "err", err)
		return
	}
	pol, _ := requestPolicy(r)
	stageName := fmt.Sprintf("stage %d of %d", r.CurrentStage+1, len(pol.Stages))
	title, body := "", ""
	switch kind {
	case notify.ApprovalWaiting:
		title = TypeLabel(r.RequestType) + " waiting for your approval"
		body = fmt.Sprintf("%q is at %s and you can approve it.", r.Title, stageName)
		if by != "" {
			body = fmt.Sprintf("%s asked: %q. It is at %s and you can approve it.", by, r.Title, stageName)
		}
	case notify.ApprovalReminder:
		title = "Reminder: " + TypeLabel(r.RequestType) + " still waiting"
		body = fmt.Sprintf("%q has been waiting at %s since %s.", r.Title, stageName, r.StageEnteredAt.UTC().Format("2 Jan 15:04 MST"))
	case notify.ApprovalEscalated:
		title = TypeLabel(r.RequestType) + " escalated to you"
		body = fmt.Sprintf("%q passed its SLA at %s. As the fallback approver you can now complete the stage alone.", r.Title, stageName)
	}
	for i, id := range ids {
		id := id
		s.notify.Emit(ctx, r.TenantID, kind, notify.Payload{
			Title: title, Body: body, Link: "/approval-inbox?id=" + r.ID.String(), Recipient: &id, SkipRoutes: i > 0,
		})
	}
}

// tellEveryone tells every owner and admin about an emergency override.
func (s *Service) tellEveryone(ctx context.Context, r store.ApprovalFlowRequest, by, reason string) {
	if s.notify == nil {
		return
	}
	ids, err := s.db.ChangeApprovers(ctx, r.TenantID, false, uuid.Nil)
	if err != nil {
		s.log.Warn("approval: could not list owners and admins", "err", err)
		return
	}
	body := fmt.Sprintf("%s used an emergency approval on %q (%s), skipping the remaining stages. Reason: %s",
		by, r.Title, TypeLabel(r.RequestType), reason)
	for i, id := range ids {
		id := id
		s.notify.Emit(ctx, r.TenantID, notify.ApprovalEmergency, notify.Payload{
			Title: "Emergency approval used", Body: body, Link: "/approval-inbox?id=" + r.ID.String(),
			Recipient: &id, SkipRoutes: i > 0,
		})
	}
}

// SourceStatus reads a source row's current status for the sweep: a change
// request or an endpoint request that ended outside the engine (cancelled,
// withdrawn, expired, or decided before the engine row existed) closes the
// engine row the same way. Set by the API layer, which knows both tables.
type SourceStatus func(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID) (status string, err error)

// EndpointOpen is the engine row for an endpoint request.
func EndpointOpen(seed store.EndpointFlowSeed) Open {
	id := seed.ID
	t := EndpointRequestType(seed.Kind, seed.Channel)
	title := "Go ahead with one " + seed.Channel + " transfer"
	if seed.Kind == "exception" {
		title = "Exception on " + seed.Channel
		if seed.PolicyName != "" {
			title += " to " + seed.PolicyName
		}
	}
	if seed.Number > 0 {
		title = fmt.Sprintf("REQ-%04d: %s", seed.Number, title)
	}
	return Open{
		RequestType: t, Title: title, Reason: seed.Reason,
		Detail: map[string]any{
			"endpoint_request_id": seed.ID.String(), "device_id": seed.DeviceID.String(),
			"channel": seed.Channel, "kind": seed.Kind, "policy": seed.PolicyName,
			"destination": seed.Destination, "operation": seed.Operation,
		},
		SourceKind: store.FlowSourceEndpoint, SourceID: &id,
		RequestedAt: seed.RequestedAt, ExpiresAt: seed.ExpiresAt,
	}
}

// EnsureEndpointTx returns the engine row for an endpoint request, creating
// it from the request when there is none.
func (s *Service) EnsureEndpointTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Open, error) {
	seed, err := store.EndpointFlowSeedTx(ctx, tx, id)
	if err != nil {
		return Open{}, err
	}
	if seed.Status != "pending" {
		// Decided, withdrawn or expired before the engine saw it: there
		// is nothing left to decide.
		return Open{}, ErrNotPending
	}
	return EndpointOpen(seed), nil
}

// EndpointDefaultRule reports whether an endpoint request is under the
// default rule (one approval by whoever the requests page admits): the
// policy copied onto its engine row, or -- with no row yet -- the policy in
// force for its type. The requests page has always accepted a decision
// from an API token with approval.decide, and under the default rule it
// still does; a policy with stages of its own needs people.
func (s *Service) EndpointDefaultRule(ctx context.Context, tenantID, id uuid.UUID) (bool, error) {
	var def bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, store.FlowSourceEndpoint, id)
		if err != nil {
			return err
		}
		var pol Policy
		if found {
			if pol, err = requestPolicy(r); err != nil {
				return err
			}
		} else {
			o, err := s.EnsureEndpointTx(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if pol, err = PolicyTx(ctx, tx, o.RequestType); err != nil {
				return err
			}
		}
		def = pol.IsDefaultRule()
		return nil
	})
	return def, err
}

// seedEndpoints gives pending endpoint requests filed by devices their
// engine row, so their SLA clock, reminders and escalation run from the
// moment they were filed, not from their first decision.
func (s *Service) seedEndpoints(ctx context.Context) {
	refs, err := s.db.PendingEndpointRequestsWithoutFlow(ctx, 500)
	if err != nil {
		s.log.Warn("approval: could not list endpoint requests", "err", err)
		return
	}
	for _, ref := range refs {
		err := s.db.InTenant(ctx, ref.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			if _, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, store.FlowSourceEndpoint, ref.ID); err != nil || found {
				return err
			}
			o, err := s.EnsureEndpointTx(ctx, tx, ref.TenantID, ref.ID)
			if err != nil {
				return err
			}
			_, _, err = s.OpenTx(ctx, tx, ref.TenantID, o)
			return err
		})
		if err != nil {
			s.log.Warn("approval: could not seed endpoint request", "request", ref.ID, "err", err)
		}
	}
}

// Tick is one pass of the sweep: engine rows for new endpoint requests,
// expiry, SLA reminders, escalation, and reconciling rows whose source
// ended elsewhere. It handles each pending request in its own tenant
// transaction.
func (s *Service) Tick(ctx context.Context, source SourceStatus) error {
	s.seedEndpoints(ctx)
	refs, err := s.db.PendingApprovalFlows(ctx, 500)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := s.tickOne(ctx, ref, source); err != nil {
			s.log.Warn("approval: sweep failed for request", "request", ref.ID, "err", err)
		}
	}
	return nil
}

func (s *Service) tickOne(ctx context.Context, ref store.PendingApprovalFlowRef, source SourceStatus) error {
	var (
		out                   Outcome
		remind, escalate, sla bool
	)
	err := s.db.InTenant(ctx, ref.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := store.LockApprovalFlowTx(ctx, tx, ref.ID)
		if err != nil || r.Status != store.FlowPending {
			return err
		}
		now := s.now()
		// A source row that ended without the engine.
		if r.SourceID != nil && source != nil &&
			(r.SourceKind == store.FlowSourceChange || r.SourceKind == store.FlowSourceEndpoint) {
			st, err := source(ctx, tx, r.SourceKind, *r.SourceID)
			if err != nil {
				return err
			}
			if mapped := sourceToFlow(st); mapped != "" {
				if err := s.closeTx(ctx, tx, &r, mapped, nil, "", "ended in its own flow"); err != nil {
					return err
				}
				out = Outcome{Request: r, Final: true}
				return nil
			}
		}
		// Expiry: the engine owns it for native and automation requests;
		// a source flow expires its own rows (reconciled above).
		if (r.SourceKind == store.FlowSourceNative || r.SourceKind == store.FlowSourceAutomation) &&
			r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			if err := s.closeTx(ctx, tx, &r, store.FlowExpired, nil, "", ""); err != nil {
				return err
			}
			if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
				TenantID: r.TenantID, ActorEmail: "system",
				Action: "approval.expire", TargetType: "approval_request", TargetID: r.ID.String(),
				Detail: mustJSON(map[string]any{"request_type": r.RequestType}),
			}); err != nil {
				return err
			}
			out = Outcome{Request: r, Final: true}
			return nil
		}
		pol, err := requestPolicy(r)
		if err != nil || r.CurrentStage >= len(pol.Stages) {
			return err
		}
		st := pol.Stages[r.CurrentStage]
		changed := false
		if st.Overdue(r.StageEnteredAt, now) && r.EscalatedStage != r.CurrentStage {
			r.EscalatedStage = r.CurrentStage
			kind := "sla_breached"
			if st.EscalateTo != nil {
				kind, escalate = "escalated", true
			} else {
				sla = true
			}
			d := map[string]any{"sla_hours": st.SLAHours}
			if st.EscalateTo != nil {
				d["escalate_to"] = st.EscalateTo.String()
			}
			if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
				RequestID: r.ID, At: now, Kind: kind, Stage: r.CurrentStage, Detail: mustJSON(d),
			}); err != nil {
				return err
			}
			if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
				TenantID: r.TenantID, ActorEmail: "system",
				Action: "approval." + kind, TargetType: "approval_request", TargetID: r.ID.String(),
				Detail: mustJSON(map[string]any{"request_type": r.RequestType, "stage": r.CurrentStage, "detail": d}),
			}); err != nil {
				return err
			}
			changed = true
		}
		if st.ReminderDue(r.StageEnteredAt, r.LastReminderAt, now) {
			r.LastReminderAt = &now
			remind = true
			if err := store.InsertApprovalFlowEventTx(ctx, tx, r.TenantID, store.ApprovalFlowEvent{
				RequestID: r.ID, At: now, Kind: "reminder", Stage: r.CurrentStage,
			}); err != nil {
				return err
			}
			changed = true
		}
		if changed {
			if err := store.UpdateApprovalFlowTx(ctx, tx, r); err != nil {
				return err
			}
		}
		out = Outcome{Request: r}
		return nil
	})
	if err != nil {
		return err
	}
	if out.Final {
		s.Announce(ctx, out)
		return nil
	}
	if escalate {
		s.tellStage(ctx, out.Request, notify.ApprovalEscalated, "")
	}
	if remind || sla {
		s.tellStage(ctx, out.Request, notify.ApprovalReminder, "")
	}
	return nil
}

// sourceToFlow maps a source row's status onto the engine's; "" while the
// source is still pending.
func sourceToFlow(st string) string {
	switch st {
	case "", "pending":
		return ""
	case "approved", "approved_apply_failed":
		return store.FlowApproved
	case "denied":
		return store.FlowRejected
	case "expired":
		return store.FlowExpired
	case "cancelled", "withdrawn", "missing":
		return store.FlowCancelled
	}
	return ""
}

// Run sweeps every interval until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration, source SourceStatus) {
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Tick(ctx, source); err != nil {
				s.log.Warn("approval: sweep failed", "err", err)
			}
		}
	}
}
