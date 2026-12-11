// Package changeapproval is the generic two-person rule for high-risk tenant
// actions: one person requests, a DIFFERENT person approves, and only then is
// the action applied.
//
// Which actions are covered is a closed list (store.ChangeAction*). Which of
// them need two people is the tenant's choice, per action, and the default is
// "direct" (store.DefaultChangeMode) -- except role.grant_admin, which is
// two-person until an owner switches it off (round-4 decision, 2026-11-29).
//
// The rules, all enforced in Go and the first also in the schema:
//
//   - the approver is never the requester (ErrSelfApproval; 0083 has the same
//     rule as a CHECK, so a bug here cannot write such a row), nor the person
//     behind the request -- the minter of the service-account token that
//     filed it (0240 has that CHECK too);
//   - a request is decided only by a person signed in, never by a
//     service-account or API-key token (ErrMachineDecider): a token is a
//     credential its minter holds, so it cannot be the second person;
//   - a request that has passed its expiry cannot be approved, and trying to
//     marks it expired and audits that;
//   - the decision, the action's own write and the audit row commit in one
//     transaction wherever the action is a pure database write. An action that
//     cannot run in that transaction (billing, which calls a payment provider)
//     runs right after the commit, and a failure there is recorded as
//     "approved_apply_failed" rather than swallowed.
//
// The package knows nothing about HTTP; internal/server/api registers one
// Executor per action and owns the routes.
package changeapproval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Policy constants.
const (
	// ExpiryWindow is how long a request stays approvable when the tenant has
	// not chosen a window (store.ChangeApprovalPolicy).
	ExpiryWindow = 24 * time.Hour
	// MinReasonLen mirrors the CHECK in 0083.
	MinReasonLen = 10
)

// Errors a caller maps to HTTP statuses.
var (
	ErrUnknownAction  = errors.New("changeapproval: unknown action")
	ErrReasonTooShort = errors.New("changeapproval: a reason of at least 10 characters is required")
	ErrNotPending     = errors.New("changeapproval: request is not pending")
	ErrExpired        = errors.New("changeapproval: request has expired")
	ErrSelfApproval   = errors.New("changeapproval: the requester cannot decide their own request")
	// ErrMachineDecider is a decision attempted with a service-account or
	// API-key token, or as a service account however signed in.
	ErrMachineDecider = errors.New("changeapproval: a change request is decided by a person signed in to the console, not by an API token")
	ErrNotRequester   = errors.New("changeapproval: only the requester can cancel")
	ErrApplyFailed    = errors.New("changeapproval: approved, but applying the change failed")
	// ErrInvalidParams is wrapped by an Executor's Validate so a caller can
	// answer 400 rather than 500.
	ErrInvalidParams = errors.New("changeapproval: invalid parameters")
)

// Executor applies one action. Validate is run when the request is made and
// again when it is approved; a request whose params no longer validate cannot
// be approved.
type Executor struct {
	// Validate checks the stored params. Required.
	Validate func(params json.RawMessage) error
	// Apply performs the action as a pure database write inside the deciding
	// transaction, so it commits or rolls back with the approval and its audit
	// row. Nil when the action has no in-transaction part.
	Apply func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error
	// AfterCommit runs once the approval has committed: for an action that
	// cannot run in the transaction, or for notices that must only go out for
	// a change that really happened. An error marks the request
	// approved_apply_failed. Nil when there is nothing to do.
	AfterCommit func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error
}

// Options configure a Service. Everything is optional.
type Options struct {
	Webhooks *webhooks.Service
	Log      *slog.Logger
	Now      func() time.Time
	// Notify tells the workspace's approvers a request is waiting (gaps-p8,
	// GC6). Nil sends nothing beyond the webhook.
	Notify *notify.Service
}

// Service is the workflow. Register executors before serving.
type Service struct {
	db       *store.DB
	webhooks *webhooks.Service
	notify   *notify.Service
	log      *slog.Logger
	now      func() time.Time
	exec     map[string]Executor
	// approvers, when set, names who is told about a request for an action
	// whose second person is not "an Owner or Admin" (SetApproverLister).
	approvers ApproverLister
	// flow, when set, runs every request through the approval workflow
	// engine (PRD 17): the workspace's policy for the action's request type
	// can add stages, parallel approvers, an SLA and escalation on top of
	// this package's own rules. With no policy saved, the engine's default
	// is one approval by whoever this package admits -- today's rule.
	flow *approvalflow.Service
}

// SetFlow connects the approval workflow engine.
func (s *Service) SetFlow(f *approvalflow.Service) { s.flow = f }

// Flow is the connected engine (nil when none).
func (s *Service) Flow() *approvalflow.Service { return s.flow }

// ApproverLister names the people to tell about a waiting request a, when
// the action's approvers are not the policy's Owners/Admins. handled false
// leaves it to the policy's roles. whoDecides finishes the notice's
// "unless … decides it".
type ApproverLister func(ctx context.Context, a store.ChangeApproval, policy store.ChangeApprovalPolicy) (ids []uuid.UUID, whoDecides string, handled bool, err error)

// SetApproverLister installs the lister (internal/server/api: an Owner/Admin
// grant is decided by any other member of the workspace).
func (s *Service) SetApproverLister(l ApproverLister) { s.approvers = l }

// New builds a Service with no executors registered.
func New(db *store.DB, opt Options) *Service {
	s := &Service{db: db, webhooks: opt.Webhooks, notify: opt.Notify, log: opt.Log, now: opt.Now, exec: map[string]Executor{}}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Executor returns the executor registered for an action, so a caller can
// wrap it (gaps-p8: a widen request rides on bundle.publish).
func (s *Service) Executor(action string) (Executor, bool) {
	e, ok := s.exec[action]
	return e, ok
}

// SetNotifier makes requests tell the approvers they are waiting.
func (s *Service) SetNotifier(n *notify.Service) { s.notify = n }

// Register installs the executor for an action. Call before serving; it is not
// safe to change while requests are in flight.
func (s *Service) Register(action string, e Executor) {
	s.exec[action] = e
}

// Mode reports whether an action applies directly or needs a second person.
// An error is returned as an error, never read as "direct": failing open would
// let a database fault switch a tenant's approval rule off.
func (s *Service) Mode(ctx context.Context, tenantID uuid.UUID, action string) (string, error) {
	if !store.ChangeAction(action) {
		return "", ErrUnknownAction
	}
	return s.db.ChangeApprovalMode(ctx, tenantID, action)
}

// ParamsHash is a stable digest of the params, recorded in the audit rows so
// the request and the decision can be shown to refer to the same change
// without copying the values into the log.
func ParamsHash(params json.RawMessage) string {
	var v any
	if err := json.Unmarshal(params, &v); err != nil {
		sum := sha256.Sum256(params)
		return hex.EncodeToString(sum[:])
	}
	norm, err := json.Marshal(v) // map keys are sorted, so this is canonical
	if err != nil {
		sum := sha256.Sum256(params)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(norm)
	return hex.EncodeToString(sum[:])
}

func (s *Service) audit(p tenancy.Principal, action, id string, detail map[string]any) store.AuditEntry {
	if p.ElevationGrantID != uuid.Nil {
		detail["elevation_grant"] = p.ElevationGrantID.String()
	}
	body, _ := json.Marshal(detail)
	uid := p.UserID
	return store.AuditEntry{
		TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
		Action: action, TargetType: "change_approval", TargetID: id, Detail: body,
	}
}

// Request stores a pending request for params and audits it in the same
// transaction. The caller has already checked that p may perform the action
// itself and that the action's mode is two_person.
func (s *Service) Request(ctx context.Context, p tenancy.Principal, action string, params any, reason string) (store.ChangeApproval, error) {
	return s.request(ctx, p, action, params, reason, nil)
}

// ErrNotResubmittable is a resubmission of a request that is still pending
// or was approved.
var ErrNotResubmittable = errors.New("changeapproval: only a denied, expired or cancelled request can be resubmitted")

// Resubmit files a denied, expired or cancelled request again, with the
// same parameters and a new reason, as the next version of the old one in
// the approval engine's history. Only its requester may. The caller has
// checked that p may still perform the action.
func (s *Service) Resubmit(ctx context.Context, p tenancy.Principal, id uuid.UUID, reason string) (store.ChangeApproval, error) {
	old, err := s.db.GetChangeApproval(ctx, p.TenantID, id)
	if err != nil {
		return store.ChangeApproval{}, err
	}
	if old.RequestedBy != p.UserID {
		return store.ChangeApproval{}, ErrNotRequester
	}
	switch old.Status {
	case store.ChangeStatusDenied, store.ChangeStatusExpired, store.ChangeStatusCancelled:
	default:
		return store.ChangeApproval{}, ErrNotResubmittable
	}
	var prev *uuid.UUID
	if s.flow != nil {
		err := s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			r, found, err := store.LockApprovalFlowBySourceTx(ctx, tx, store.FlowSourceChange, old.ID)
			if found {
				prev = &r.ID
			}
			return err
		})
		if err != nil {
			return store.ChangeApproval{}, err
		}
	}
	return s.request(ctx, p, old.Action, old.Params, reason, prev)
}

func (s *Service) request(ctx context.Context, p tenancy.Principal, action string, params any, reason string, previousFlow *uuid.UUID) (store.ChangeApproval, error) {
	e, ok := s.exec[action]
	if !ok || !store.ChangeAction(action) {
		return store.ChangeApproval{}, ErrUnknownAction
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < MinReasonLen {
		return store.ChangeApproval{}, ErrReasonTooShort
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return store.ChangeApproval{}, fmt.Errorf("changeapproval: marshal params: %w", err)
	}
	if err := e.Validate(raw); err != nil {
		return store.ChangeApproval{}, err
	}

	now := s.now()
	a := store.ChangeApproval{
		TenantID: p.TenantID, ID: store.NewID(), Action: action, Params: raw, Reason: reason,
		RequestedBy: p.UserID, RequestedByEmail: p.Email, RequestedAt: now,
		ExpiresAt: now.Add(ExpiryWindow), Status: store.ChangeStatusPending,
	}
	if human := RequesterHuman(p); human != uuid.Nil {
		a.RequestedByHuman = &human
	}
	var policy store.ChangeApprovalPolicy
	err = s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The tenant's own window (gaps-p8, GC6; 24 hours unless set).
		var err error
		if policy, err = store.ChangeApprovalPolicyTx(ctx, tx); err != nil {
			return err
		}
		a.ExpiresAt = now.Add(policy.Expiry())
		var flowPolicy approvalflow.Policy
		if s.flow != nil {
			// A multi-stage policy may need longer than the two-person
			// window: its own expiry, when it sets one, wins. The default
			// policy sets none, so the window is unchanged.
			if flowPolicy, err = approvalflow.PolicyTx(ctx, tx, approvalflow.ChangeRequestType(action)); err != nil {
				return err
			}
			if flowPolicy.ExpiryHours > 0 {
				a.ExpiresAt = now.Add(time.Duration(flowPolicy.ExpiryHours) * time.Hour)
			}
		}
		if err := store.InsertChangeApprovalTx(ctx, tx, a); err != nil {
			return err
		}
		if s.flow != nil {
			uid, sid, exp := p.UserID, a.ID, a.ExpiresAt
			var excluded []uuid.UUID
			if a.RequestedByHuman != nil && *a.RequestedByHuman != p.UserID {
				excluded = append(excluded, *a.RequestedByHuman)
			}
			if _, _, err := s.flow.OpenTx(ctx, tx, p.TenantID, approvalflow.Open{
				RequestType: approvalflow.ChangeRequestType(action),
				Title:       "Asked to " + ActionPhrase(action),
				Detail:      map[string]any{"action": action, "params_hash": ParamsHash(raw)},
				Reason:      reason, RequestedBy: &uid, SourceKind: store.FlowSourceChange, SourceID: &sid,
				ExcludedDeciders: excluded, RequestedAt: now, ExpiresAt: &exp, PreviousID: previousFlow,
			}); err != nil {
				return err
			}
		}
		_, err = s.db.AppendAuditTx(ctx, tx, s.audit(p, "change_approval.request", a.ID.String(), map[string]any{
			"action": action, "params_hash": ParamsHash(raw), "reason": reason,
			"expires_at": a.ExpiresAt,
		}))
		return err
	})
	if err != nil {
		return store.ChangeApproval{}, fmt.Errorf("changeapproval: request: %w", err)
	}

	s.webhooks.Emit(ctx, p.TenantID, webhooks.EventChangeApprovalRequested, map[string]any{
		"approval_id": a.ID.String(), "action": action, "requested_by": p.Email,
		"expires_at": a.ExpiresAt, "link": s.webhooks.Link("/change-approvals"),
	})
	s.tellApprovers(ctx, p, a, policy)
	return a, nil
}

// tellApprovers sends the "waiting for your approval" notice to each person
// the policy names, never the requester. Each gets their own feed row and
// email (per their notification preferences); the workspace's routes hear
// about it once.
func (s *Service) tellApprovers(ctx context.Context, p tenancy.Principal, a store.ChangeApproval, policy store.ChangeApprovalPolicy) {
	if s.notify == nil {
		return
	}
	var (
		ids     []uuid.UUID
		who     = "an Owner or Admin"
		handled bool
		err     error
	)
	if s.approvers != nil {
		var w string
		if ids, w, handled, err = s.approvers(ctx, a, policy); err != nil {
			s.log.Warn("change approval: could not list approvers", "err", err)
			return
		}
		if handled && w != "" {
			who = w
		}
	}
	if !handled {
		if ids, err = s.db.ChangeApprovers(ctx, p.TenantID, policy.NotifyRoles == store.NotifyOwners, p.UserID); err != nil {
			s.log.Warn("change approval: could not list approvers", "err", err)
			return
		}
	}
	title := "A change is waiting for your approval"
	body := fmt.Sprintf("%s asked to %s. It expires %s unless %s decides it.",
		p.Email, ActionPhrase(a.Action), a.ExpiresAt.UTC().Format("2 Jan 15:04 MST"), who)
	for i, id := range ids {
		id := id
		s.notify.Emit(ctx, p.TenantID, notify.ChangeApprovalRequested, notify.Payload{
			Title: title, Body: body, Link: "/change-approvals", Recipient: &id, SkipRoutes: i > 0,
		})
	}
}

// ActionPhrase is an action as the end of "X asked to …".
func ActionPhrase(action string) string {
	switch action {
	case store.ChangeActionEnforcementDisable:
		return "turn enforcement off"
	case store.ChangeActionRetention:
		return "change data retention"
	case store.ChangeActionBilling:
		return "change the billing plan"
	case store.ChangeActionBundlePublish:
		return "publish policies"
	case store.ChangeActionAgentSecretsRotate:
		return "rotate agent secrets"
	case store.ChangeActionAgentUpdateStart:
		return "start an agent update"
	case store.ChangeActionPatchExpedite:
		return "expedite a known-exploited patch"
	case store.ChangeActionScriptRunHigh:
		return "run a high-tier script"
	case store.ChangeActionRemoteUnattended:
		return "start an unattended remote session"
	case store.ChangeActionBreakGlassActivate:
		return "take break-glass access"
	case store.ChangeActionJITAccess:
		return "take time-boxed just-in-time access"
	case store.ChangeActionRoleGrantAdmin:
		return "make someone an Owner or Admin"
	case store.ChangeActionIntegrationChange:
		return "change an integration"
	case store.ChangeActionDiscoveryDelete:
		return "delete files found by discovery"
	}
	return action
}

// RequesterHuman is the person behind a request p files: p itself for a
// console session, the token's minter for a service-account token (zero
// when no minter is recorded).
func RequesterHuman(p tenancy.Principal) uuid.UUID {
	if p.ServiceAccountTokenID != uuid.Nil {
		return p.TokenMintedBy
	}
	return p.UserID
}

// Decide approves or denies a pending request.
//
// One transaction: the row is locked FOR UPDATE so two deciders serialise, the
// status, expiry and self-approval rules are checked on what was read under
// the lock, the in-transaction part of the action runs, the status changes and
// the audit row is written. Any failure rolls all of it back and the request
// stays pending.
//
// An expired request is the one case that commits on a refusal: it is marked
// expired and audited, then ErrExpired is returned.
func (s *Service) Decide(ctx context.Context, approver tenancy.Principal, id uuid.UUID, approve bool, note string) (store.ChangeApproval, error) {
	note = strings.TrimSpace(note)
	var (
		out     store.ChangeApproval
		expired bool
		flowOut approvalflow.Outcome
	)
	// A token is a credential its minter holds: it is never the second
	// person, whichever account it is on. Checked before anything is read,
	// for a deny as much as an approve -- a veto is a decision too.
	if approver.ServiceAccountTokenID != uuid.Nil {
		return store.ChangeApproval{}, ErrMachineDecider
	}
	err := s.db.InTenant(ctx, approver.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Nor is a service account, however it came to hold a principal.
		var machine bool
		if err := tx.QueryRow(ctx, `select is_service_account from users where id = $1`, approver.UserID).Scan(&machine); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if machine {
			return ErrMachineDecider
		}
		a, err := store.LockChangeApprovalTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.Status != store.ChangeStatusPending {
			return ErrNotPending
		}
		if a.RequestedBy == approver.UserID ||
			(a.RequestedByHuman != nil && *a.RequestedByHuman == approver.UserID) {
			return ErrSelfApproval
		}
		now := s.now()
		if now.After(a.ExpiresAt) {
			if err := store.UpdateChangeApprovalTx(ctx, tx, id, store.ChangeStatusExpired, nil, "", now); err != nil {
				return err
			}
			if _, err := s.db.AppendAuditTx(ctx, tx, s.audit(approver, "change_approval.expire", id.String(), map[string]any{
				"action": a.Action, "requested_by": a.RequestedByEmail, "requested_by_id": a.RequestedBy.String(),
				"params_hash": ParamsHash(a.Params), "attempted_by": approver.Email,
			})); err != nil {
				return err
			}
			if s.flow != nil {
				if err := s.flow.SourceCloseTx(ctx, tx, store.FlowSourceChange, id, store.FlowExpired, nil, ""); err != nil {
					return err
				}
			}
			expired = true
			return nil
		}

		e, ok := s.exec[a.Action]
		if !ok {
			return ErrUnknownAction
		}
		// The approval engine: this approval may be one of several the
		// policy asks for, or one stage of several. Short of the end it is
		// recorded (with its own audit row) and the request stays pending;
		// at the end -- always, under the default policy -- the change is
		// applied below, in this same transaction.
		if s.flow != nil {
			o, err := s.flow.SourceDecideTx(ctx, tx, store.FlowSourceChange, id, approver.UserID, approve, note)
			if err != nil {
				return err
			}
			flowOut = o
			if !o.Final {
				out = a
				return nil
			}
		}
		status, auditAction := store.ChangeStatusDenied, "change_approval.deny"
		if approve {
			status, auditAction = store.ChangeStatusApproved, "change_approval.approve"
			if err := e.Validate(a.Params); err != nil {
				return err
			}
			if e.Apply != nil {
				if err := e.Apply(ctx, tx, approver, a); err != nil {
					return err
				}
			}
		}
		by := approver.UserID
		if err := store.UpdateChangeApprovalTx(ctx, tx, id, status, &by, note, now); err != nil {
			return err
		}
		// Requester and approver both on the one entry: the point of the rule.
		if _, err := s.db.AppendAuditTx(ctx, tx, s.audit(approver, auditAction, id.String(), map[string]any{
			"action": a.Action, "requested_by": a.RequestedByEmail, "requested_by_id": a.RequestedBy.String(),
			"approver": approver.Email, "approver_id": approver.UserID.String(),
			"params_hash": ParamsHash(a.Params), "note": note,
		})); err != nil {
			return err
		}
		a.Status, a.DecidedBy, a.DecidedByEmail, a.DecidedAt, a.DecisionNote = status, &by, approver.Email, &now, note
		out = a
		return nil
	})
	if err != nil {
		return store.ChangeApproval{}, err
	}
	if expired {
		return store.ChangeApproval{}, ErrExpired
	}
	s.flow.Announce(ctx, flowOut)
	if out.Status == store.ChangeStatusPending {
		// One approval of several: recorded, nothing applied yet.
		return out, nil
	}

	var applyErr error
	if out.Status == store.ChangeStatusApproved {
		if e := s.exec[out.Action]; e.AfterCommit != nil {
			if err := e.AfterCommit(ctx, approver, out); err != nil {
				applyErr = err
				s.log.Error("approved change could not be applied",
					"approval", out.ID, "action", out.Action, "err", err)
				if serr := s.db.SetChangeApprovalStatus(ctx, out.TenantID, out.ID, store.ChangeStatusApprovedApplyFail); serr != nil {
					s.log.Error("could not record approved_apply_failed", "approval", out.ID, "err", serr)
				}
				out.Status = store.ChangeStatusApprovedApplyFail
			}
		}
	}

	s.webhooks.Emit(ctx, approver.TenantID, webhooks.EventChangeApprovalDecided, map[string]any{
		"approval_id": out.ID.String(), "action": out.Action, "status": out.Status,
		"requested_by": out.RequestedByEmail, "decided_by": approver.Email,
		"link": s.webhooks.Link("/change-approvals"),
	})
	if applyErr != nil {
		return out, fmt.Errorf("%w: %v", ErrApplyFailed, applyErr)
	}
	return out, nil
}

// Cancel withdraws a pending request. Only the requester may.
func (s *Service) Cancel(ctx context.Context, p tenancy.Principal, id uuid.UUID) (store.ChangeApproval, error) {
	var out store.ChangeApproval
	err := s.db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		a, err := store.LockChangeApprovalTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.RequestedBy != p.UserID {
			return ErrNotRequester
		}
		if a.Status != store.ChangeStatusPending {
			return ErrNotPending
		}
		now := s.now()
		if err := store.UpdateChangeApprovalTx(ctx, tx, id, store.ChangeStatusCancelled, nil, "", now); err != nil {
			return err
		}
		if s.flow != nil {
			uid := p.UserID
			if err := s.flow.SourceCloseTx(ctx, tx, store.FlowSourceChange, id, store.FlowCancelled, &uid, p.Email); err != nil {
				return err
			}
		}
		if _, err := s.db.AppendAuditTx(ctx, tx, s.audit(p, "change_approval.cancel", id.String(), map[string]any{
			"action": a.Action, "requested_by": a.RequestedByEmail, "params_hash": ParamsHash(a.Params),
		})); err != nil {
			return err
		}
		a.Status = store.ChangeStatusCancelled
		out = a
		return nil
	})
	if err != nil {
		return store.ChangeApproval{}, err
	}
	return out, nil
}
