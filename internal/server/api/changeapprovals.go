package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Two-person change approval. See internal/server/changeapproval for the rules.
//
//	GET  /api/v1/change-approvals?status=     list (approval.decide, approval.configure or export.read)
//	POST /api/v1/change-approvals/{id}/approve  approval.decide, never the requester
//	POST /api/v1/change-approvals/{id}/deny     approval.decide
//	POST /api/v1/change-approvals/{id}/cancel   the requester only
//	GET  /api/v1/change-approvals/settings    the mode of every action
//	PUT  /api/v1/change-approvals/settings    approval.configure  {"action","mode"}
//	     switching a mode off: an owner, with step-up and X-Step-Up-Reason
//
// The covered actions answer 202 {approval_id, status:"pending"} instead of
// applying when their mode is two_person. The default mode is direct, in which
// case the handlers behave exactly as they did before.

// retentionParams is what an approved retention change applies.
type retentionParams struct {
	EventDays    int `json:"event_days"`
	EvidenceDays int `json:"evidence_days"`
	IncidentDays int `json:"incident_days"`
	LakeDays     int `json:"lake_days"`
	// ActivityDays: zero in a request parked before 0641, which keeps the
	// stored value (PutRetentionSettingsTx).
	ActivityDays int `json:"activity_days,omitempty"`
}

func (p retentionParams) settings() store.RetentionSettings {
	return store.RetentionSettings{
		EventDays: p.EventDays, EvidenceDays: p.EvidenceDays,
		IncidentDays: p.IncidentDays, LakeDays: p.LakeDays, ActivityDays: p.ActivityDays,
	}
}

// enforcementParams is what an approved enforcement disable applies.
type enforcementParams struct {
	Reason string `json:"reason"`
}

// planParams is what an approved plan change applies.
type planParams struct {
	Plan  string `json:"plan"`
	Cycle string `json:"cycle"`
}

// txAudit writes an audit row inside a transaction the caller holds, stamping
// an active elevation grant the way auditOn does.
func (s *Server) txAudit(ctx context.Context, tx pgx.Tx, p tenancy.Principal, action, targetType, target string, detail map[string]any) error {
	if p.ElevationGrantID != uuid.Nil {
		detail["elevation_grant"] = p.ElevationGrantID.String()
	}
	if stepUp := stepUpAuditDetail(ctx); stepUp != nil && detail != nil {
		detail["step_up"] = stepUp
	}
	body, _ := json.Marshal(detail)
	uid := p.UserID
	_, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
		TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
		Action: action, TargetType: targetType, TargetID: target, Detail: body,
	})
	return err
}

// registerChangeExecutors installs what each covered action does once a
// second person approves it.
func (s *Server) registerChangeExecutors() {
	s.changes.Register(store.ChangeActionRetention, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var rp retentionParams
			if err := json.Unmarshal(raw, &rp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if err := retention.Validate(rp.settings()); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			var rp retentionParams
			if err := json.Unmarshal(a.Params, &rp); err != nil {
				return err
			}
			set := rp.settings()
			set.TenantID = a.TenantID
			set.UpdatedBy = &a.RequestedBy
			if _, err := store.PutRetentionSettingsTx(ctx, tx, set); err != nil {
				return err
			}
			return s.txAudit(ctx, tx, approver, "retention.configure", "tenant", a.TenantID.String(), map[string]any{
				"event_days": rp.EventDays, "evidence_days": rp.EvidenceDays,
				"incident_days": rp.IncidentDays, "lake_days": rp.LakeDays, "activity_days": rp.ActivityDays,
				"change_approval": a.ID.String(), "requested_by": a.RequestedByEmail,
			})
		},
	})

	s.changes.Register(store.ChangeActionEnforcementDisable, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var ep enforcementParams
			if err := json.Unmarshal(raw, &ep); err != nil || strings.TrimSpace(ep.Reason) == "" {
				return fmt.Errorf("%w: a reason is required", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			var ep enforcementParams
			if err := json.Unmarshal(a.Params, &ep); err != nil {
				return err
			}
			if err := store.SetEnforcementTx(ctx, tx, a.TenantID, true, ep.Reason, time.Now()); err != nil {
				return err
			}
			return s.txAudit(ctx, tx, approver, "enforcement.disable", "tenant", a.TenantID.String(), map[string]any{
				"reason": ep.Reason, "change_approval": a.ID.String(), "requested_by": a.RequestedByEmail,
			})
		},
		// Announced only now, for a change that really happened.
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var ep enforcementParams
			_ = json.Unmarshal(a.Params, &ep)
			s.notify.Emit(ctx, a.TenantID, notify.EnforcementDisabled, notify.Payload{
				Title: "Emergency stop engaged",
				Body: a.RequestedByEmail + " asked and " + approver.Email +
					" approved engaging the emergency stop: " + ep.Reason +
					". Agents stop blocking on their next heartbeat and keep reporting.",
				Link: "/",
			})
			s.webhooks.Emit(ctx, a.TenantID, webhooks.EventEnforcementDisabled, map[string]any{
				"reason": ep.Reason, "disabled_by": a.RequestedByEmail, "approved_by": approver.Email,
				"link": s.webhooks.Link("/"),
			})
			s.log.Warn("enforcement switch changed",
				"tenant", a.TenantID, "disabled", true, "by", a.RequestedByEmail,
				"approved_by", approver.Email, "reason", ep.Reason)
			return nil
		},
	})

	s.changes.Register(store.ChangeActionBilling, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var pp planParams
			if err := json.Unmarshal(raw, &pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if _, ok := billing.Find(pp.Plan); !ok {
				return fmt.Errorf("%w: unknown plan", changeapproval.ErrInvalidParams)
			}
			if !billing.ValidCycle(pp.Cycle) {
				return fmt.Errorf("%w: cycle must be monthly or yearly", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		// Billing talks to the payment provider and cannot run inside the
		// deciding transaction, so it runs right after the commit; a failure is
		// recorded as approved_apply_failed. The whole plan-change logic runs
		// again against the state as it is now, so a change that is no longer
		// valid is refused rather than forced.
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var pp planParams
			if err := json.Unmarshal(a.Params, &pp); err != nil {
				return err
			}
			rec := &captureWriter{header: http.Header{}, code: http.StatusOK}
			req := (&http.Request{
				Method: http.MethodPost, URL: &url.URL{Path: "/api/v1/billing/plan"}, Header: http.Header{},
			}).WithContext(ctx)
			s.planChange(rec, req, approver, changePlanRequest{Plan: pp.Plan, Cycle: pp.Cycle}, true)
			if rec.code >= 400 {
				return errors.New(rec.message())
			}
			return nil
		},
	})
}

// ErrDraftChanged refuses an approval for a publish whose policies or
// classifiers have changed since it was requested.
var errDraftChanged = errors.New("the policies or classifiers have changed since this publish was requested; deny it and ask for a new one")

// registerPublishExecutor installs bundle.publish: a publish that waited for
// a second person. Checked again at approval against the state then -- the
// draft must still be what was requested, and the plan must still cover
// every rule -- and published right after the approval commits, as the
// requester, with the approver on the audit entry.
func (s *Server) registerPublishExecutor() {
	s.changes.Register(store.ChangeActionBundlePublish, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var pp publishParams
			if err := json.Unmarshal(raw, &pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if pp.RestoreFrom != nil {
				if *pp.RestoreFrom <= 0 {
					return fmt.Errorf("%w: a positive version to restore is required", changeapproval.ErrInvalidParams)
				}
				return nil
			}
			if !rollout.ValidSpeed(pp.Speed) || pp.Draft == "" {
				return fmt.Errorf("%w: a speed and a draft digest are required", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		// Read-only checks, inside the decision so a refusal leaves the
		// request pending and says why.
		Apply: func(ctx context.Context, _ pgx.Tx, _ tenancy.Principal, a store.ChangeApproval) error {
			var pp publishParams
			if err := json.Unmarshal(a.Params, &pp); err != nil {
				return err
			}
			if s.bundles == nil {
				return errors.New("policy distribution is not configured")
			}
			if pp.RestoreFrom != nil {
				// The content is fixed by the version; what can have changed
				// is the plan.
				source, err := s.db.BundleByVersion(ctx, a.TenantID, *pp.RestoreFrom)
				if err != nil {
					return err
				}
				old, err := bundle.DecodePolicies(source)
				if err != nil {
					return err
				}
				rules := make([]planRule, 0, len(old))
				for _, pol := range old {
					rules = append(rules, planRule{Name: pol.Name, Match: pol.Match})
				}
				_, beyond, err := s.rulesBeyondPlanIn(ctx, a.TenantID, rules)
				if err != nil {
					return err
				}
				if len(beyond) > 0 {
					return fmt.Errorf("%w: %s use features this plan does not include",
						changeapproval.ErrInvalidParams, strings.Join(beyond, ", "))
				}
				return nil
			}
			draft, err := s.bundles.Draft(ctx, a.TenantID)
			if err != nil {
				return err
			}
			if bundle.Digest(draft) != pp.Draft {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, errDraftChanged)
			}
			_, beyond, err := s.rulesBeyondPlan(ctx, a.TenantID)
			if err != nil {
				return err
			}
			if len(beyond) > 0 {
				return fmt.Errorf("%w: %s use features this plan does not include",
					changeapproval.ErrInvalidParams, strings.Join(beyond, ", "))
			}
			return nil
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var pp publishParams
			if err := json.Unmarshal(a.Params, &pp); err != nil {
				return err
			}
			requester := a.RequestedBy
			var (
				record store.Bundle
				detail map[string]any
				action = "bundle.publish"
			)
			if pp.RestoreFrom != nil {
				restored, source, err := s.bundles.Restore(ctx, a.TenantID, *pp.RestoreFrom, &requester, pp.Note, nil)
				if err != nil {
					return err
				}
				record, action = restored, "bundle.restore"
				detail = scopeDetail(map[string]any{
					"version": record.Version, "restored_from": *pp.RestoreFrom,
					"policy_count": record.PolicyCount, "size_bytes": len(record.Payload),
					"note": pp.Note,
				}, source.DeviceGroupID)
			} else {
				superseded := s.supersedable(ctx, a.TenantID, pp.DeviceGroupID)
				approvedOpts := rollout.RolloutOptionsFor(pp.Speed)
				approvedOpts.CarryRing = pp.CarryRing
				published, err := s.bundles.PublishWith(ctx, a.TenantID, pp.DeviceGroupID, &requester, pp.Note,
					approvedOpts)
				if err != nil {
					return err
				}
				record = published
				detail = publishDetail(record, pp.DeviceGroupID, pp.Note, pp.Speed, superseded)
			}
			detail["change_approval"] = a.ID.String()
			detail["requested_by"] = a.RequestedByEmail
			detail["approved_by"] = approver.Email
			body, _ := json.Marshal(detail)
			uid := approver.UserID
			_, err := s.db.AppendAudit(ctx, store.AuditEntry{
				TenantID: a.TenantID, ActorID: &uid, ActorEmail: approver.Email,
				Action: action, TargetType: "policy_bundle", TargetID: record.ID.String(),
				Detail: body,
			})
			if err != nil {
				s.log.Error("published, but the audit entry was not written", "err", err, "bundle", record.ID)
			}
			return nil
		},
	})
}

// captureWriter is a ResponseWriter that keeps the status and error text, so
// handler logic written against one can be run outside a request.
type captureWriter struct {
	header http.Header
	code   int
	body   []byte
}

func (c *captureWriter) Header() http.Header  { return c.header }
func (c *captureWriter) WriteHeader(code int) { c.code = code }
func (c *captureWriter) Write(b []byte) (int, error) {
	if len(c.body) < 4<<10 {
		c.body = append(c.body, b...)
	}
	return len(b), nil
}

// message extracts the "error" field writeError produced.
func (c *captureWriter) message() string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(c.body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return fmt.Sprintf("status %d", c.code)
}

// gateChange is the hook the covered handlers call after they have validated
// their input and checked the caller's own permission. It returns true when it
// has answered the request:
//
//   - mode two_person: a pending request is stored and the caller gets 202;
//   - a failure to read the mode or store the request: the error response.
//
// It returns false in the default direct mode, and the handler carries on
// unchanged.
func (s *Server) gateChange(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string, params any, reason string) bool {
	mode, err := s.changes.Mode(r.Context(), p.TenantID, action)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if mode != store.ChangeModeTwoPerson {
		return false
	}
	a, err := s.changes.Request(r.Context(), p, action, params, reason)
	if err != nil {
		s.changeError(w, r, err)
		return true
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
		"message": "This change needs a second person to approve it.",
	})
	return true
}

// changeError maps the workflow's errors onto statuses.
func (s *Server) changeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrChangeApprovalNotFound):
		writeError(w, r, http.StatusNotFound, "change request not found")
	case errors.Is(err, changeapproval.ErrReasonTooShort):
		writeError(w, r, http.StatusBadRequest, "a reason of at least 10 characters is required for a change that needs approval")
	case errors.Is(err, changeapproval.ErrUnknownAction), errors.Is(err, changeapproval.ErrInvalidParams):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, changeapproval.ErrSelfApproval):
		writeError(w, r, http.StatusForbidden, "you cannot decide your own request, or one filed with an API token you minted")
	case errors.Is(err, changeapproval.ErrMachineDecider):
		writeErrorCode(w, r, http.StatusForbidden, "human_decision_required",
			"A change request is approved or rejected by a person signed in to the console, never with an API token.", nil)
	case errors.Is(err, changeapproval.ErrNotRequester):
		writeError(w, r, http.StatusForbidden, "only the requester can cancel a request")
	case errors.Is(err, changeapproval.ErrNotPending):
		writeError(w, r, http.StatusConflict, "this request has already been decided")
	case errors.Is(err, changeapproval.ErrExpired):
		writeError(w, r, http.StatusConflict, "this request expired; ask again")
	case errors.Is(err, changeapproval.ErrApplyFailed):
		// err reads "<ErrApplyFailed>: <why>"; say it once.
		why := strings.TrimPrefix(err.Error(), changeapproval.ErrApplyFailed.Error()+": ")
		writeError(w, r, http.StatusBadGateway, "Approved, but the change could not be applied: "+why)
	default:
		// The approval engine's refusals: not an approver of this stage,
		// approved an earlier stage, excluded, and so on.
		s.flowError(w, r, err)
	}
}

// changeReader admits who may read requests and settings: deciders, approval
// administrators and auditors.
func (s *Server) changeReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, false
	}
	if !set.Has(rbac.ApprovalDecide) && !set.Has(rbac.ApprovalConfigure) && !set.Has(rbac.ExportRead) {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false
	}
	p.ElevationGrantID = grant
	return p, true
}

func (s *Server) handleListChangeApprovals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.changeReader(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", store.ChangeStatusPending, store.ChangeStatusApproved, store.ChangeStatusDenied,
		store.ChangeStatusExpired, store.ChangeStatusCancelled, store.ChangeStatusApprovedApplyFail:
	default:
		writeError(w, r, http.StatusBadRequest, "unknown status")
		return
	}
	rows, err := s.db.ListChangeApprovals(r.Context(), p.TenantID, status, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Whether the caller may approve each pending one, and if not why, so
	// the console offers Approve only to those who can (N6).
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	views := make([]changeApprovalView, 0, len(rows))
	for _, a := range rows {
		v := changeApprovalView{ChangeApproval: a}
		if a.Status == store.ChangeStatusPending {
			v.WhyNotApprove = s.approveBlocker(r.Context(), p, a, set)
			v.MayApprove = v.WhyNotApprove == ""
			v.AppliesWith = appliesWith(a)
		}
		views = append(views, v)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approvals": views})
}

type changeDecisionBody struct {
	Note string `json:"note"`
}

func (s *Server) decideChange(w http.ResponseWriter, r *http.Request, approve bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p.ElevationGrantID = grant
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	// Approvals are a two-person control: the second person is a person. A
	// service-account or API-key token is a credential whoever minted it
	// holds -- an admin who files a request and approves it with a token
	// they minted on an admin service account (the SCIM key's, say) is one
	// person turning both keys. Refused for a deny as well: a veto is a
	// decision too. changeapproval.Decide refuses it again.
	if p.ServiceAccountTokenID != uuid.Nil {
		s.auditOn(r, p, "authz.denied", "change_approval", id.String(), map[string]any{
			"credential": "service_account_token", "token_id": p.ServiceAccountTokenID.String(),
			"decision": map[bool]string{true: "approve", false: "deny"}[approve],
		})
		s.changeError(w, r, changeapproval.ErrMachineDecider)
		return
	}
	// Who may decide depends on the action: an Owner/Admin grant is decided
	// by any other active human member of the workspace (round-4 decision,
	// role_grant_authority.go); everything else by approval.decide. The
	// request is only read once the caller is one or the other, so a caller
	// who is neither learns nothing about which ids exist.
	member, err := s.grantAdminDeciderBlocker(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !set.Has(rbac.ApprovalDecide) && member != "" {
		s.auditOn(r, p, "authz.denied", "permission", string(rbac.ApprovalDecide), map[string]any{"permission": string(rbac.ApprovalDecide)})
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	pending, err := s.db.GetChangeApproval(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, store.ErrChangeApprovalNotFound) {
			writeError(w, r, http.StatusNotFound, "no such request")
			return
		}
		s.fail(w, r, err)
		return
	}
	grantAdmin := pending.Action == store.ChangeActionRoleGrantAdmin
	switch {
	case grantAdmin && member != "":
		s.auditOn(r, p, "authz.denied", "change_approval", id.String(), map[string]any{"reason": member})
		writeErrorCode(w, r, http.StatusForbidden, "cannot_approve", "You can't decide this: "+member+".", nil)
		return
	case !grantAdmin && !set.Has(rbac.ApprovalDecide):
		s.auditOn(r, p, "authz.denied", "permission", string(rbac.ApprovalDecide), map[string]any{"permission": string(rbac.ApprovalDecide)})
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	var body changeDecisionBody
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed body")
			return
		}
	}
	// Approving applies the change, so the approver has to be someone who could
	// have made it. An analyst holds approval.decide (it is how they settle
	// device and justification requests) but not retention.change or the kill
	// switch, and an analyst releasing an administrator's retention change was
	// the second key on a lock they could not have turned themselves. Denying is
	// a veto, not an act on the setting, so it stays with approval.decide.
	//
	// An Owner/Admin grant is the exception the workspace owner decided on
	// (2026-11-29): its authority is the requester's (or the identity
	// provider mapping's), checked again at apply time, and the second person
	// is a check by anyone else in the organisation, never the person it
	// elevates.
	if approve {
		if grantAdmin {
			v, err := s.roleGrantViewOf(r.Context(), p.TenantID, pending)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if why := s.roleGrantBlocker(p, pending, v); why != "" {
				s.auditOn(r, p, "authz.denied", "change_approval", id.String(), map[string]any{"reason": why})
				writeErrorCode(w, r, http.StatusForbidden, "cannot_approve", "You can't approve this: "+why+".", nil)
				return
			}
		} else if perm, gated := gatedPermission(pending.Action); gated && !set.Has(perm) {
			s.auditOn(r, p, "authz.denied", "permission", string(perm), map[string]any{"permission": string(perm), "approval": id.String()})
			writeError(w, r, http.StatusForbidden,
				"approving this change needs the permission to make it ("+string(perm)+"); you can deny it instead")
			return
		}
		// Approving applies the change, so it owes the same second factor the
		// request did (approvalStepUp). An approval that skipped it would be
		// the way round the step-up the requester had to give.
		if !s.approvalStepUp(w, r, p, pending.Action) {
			return
		}
	}
	a, err := s.changes.Decide(r.Context(), p, id, approve, body.Note)
	if err != nil {
		if approve && errors.Is(err, breakglass.ErrAlreadyActive) {
			// The grant was created in Apply; a refusal there rolls the
			// decision back, so the request stays pending and says why.
			writeError(w, r, http.StatusConflict, "the requester already holds a live break-glass grant; end it first")
			return
		}
		s.changeError(w, r, err)
		return
	}
	if approve && a.Status == store.ChangeStatusPending {
		// The workspace's approval policy asks for more than one approval
		// (another approver in this stage, or a later stage): this one is
		// recorded, and nothing is applied yet.
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"id": a.ID, "status": a.Status, "action": a.Action,
			"message": "Your approval is recorded. The request now waits for the next approver or stage in this workspace's approval policy.",
		})
		return
	}
	if !approve && a.Status == store.ChangeStatusPending {
		writeJSON(w, r, http.StatusAccepted, map[string]any{"id": a.ID, "status": a.Status, "action": a.Action})
		return
	}
	writeJSON(w, r, http.StatusOK, a)
}

// stepUpKind is the second factor an act asks for before it is done -- or,
// for an act that waits for a second person, before it is queued.
type stepUpKind int

const (
	stepUpNone stepUpKind = iota
	stepUpOrdinary
	stepUpProtection
)

// approvalStepUps names the actions whose approval owes more than the
// ordinary step-up. Approving any change is the act that applies it, and
// the approval is the second key of a compliance control, so every approval
// asks for a fresh second factor and a reason (requireStepUp) -- including
// those whose request asks for none (billing, retention, a bundle publish, a
// patch expedite, an Owner/Admin grant, an integration change): the
// approver is the one who makes it happen, and a stolen session must not be
// enough to be the second person. Listed here is only what asks for more:
//
//   - enforcement.disable: requireProtectionStepUp (rollout.go), the same
//     bar the direct switch-off sets
//
// Denying asks for none: a veto changes nothing.
var approvalStepUps = map[string]stepUpKind{
	store.ChangeActionEnforcementDisable: stepUpProtection,
}

// approvalStepUp asks for the step-up approving action owes, writing the
// refusal itself. It reports whether the approval may go ahead.
func (s *Server) approvalStepUp(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string) bool {
	if approvalStepUps[action] == stepUpProtection {
		return s.requireProtectionStepUp(w, r, p, action)
	}
	return s.requireStepUp(w, r, p, action)
}

func (s *Server) handleApproveChange(w http.ResponseWriter, r *http.Request) {
	s.decideChange(w, r, true)
}

func (s *Server) handleDenyChange(w http.ResponseWriter, r *http.Request) {
	s.decideChange(w, r, false)
}

func (s *Server) handleCancelChange(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	a, err := s.changes.Cancel(r.Context(), p, id)
	if err != nil {
		s.changeError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, a)
}

func (s *Server) handleGetChangeSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.changeReader(w, r)
	if !ok {
		return
	}
	modes, err := s.db.ChangeApprovalSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"settings": modes,
		"warnings": map[string]string{
			store.ChangeActionEnforcementDisable: "Two-person approval on this action delays the panic button: " +
				"turning enforcement off waits for a second person. Turning it back on is never gated.",
		},
	})
}

type changeSettingBody struct {
	Action string `json:"action"`
	Mode   string `json:"mode"`
}

func (s *Server) handlePutChangeSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	var body changeSettingBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !store.ChangeAction(body.Action) {
		writeError(w, r, http.StatusBadRequest, "unknown action")
		return
	}
	if body.Action == store.ChangeActionScriptRunHigh {
		// A high-tier script is always two-person; the 400 above is the whole
		// answer, and the return is what keeps the second response from
		// being written on top of it.
		writeError(w, r, http.StatusBadRequest, "a high-tier script always needs a second person; there is no mode to set")
		return
	}
	if body.Action == store.ChangeActionDiscoveryDelete {
		writeError(w, r, http.StatusBadRequest, "deleting discovered files always needs a second person; there is no mode to set")
		return
	}
	if body.Action == store.ChangeActionRemoteUnattended {
		// Not a tenant's choice: nobody is at the device to say no (remote.go).
		writeError(w, r, http.StatusBadRequest, "an unattended remote session always needs a second person")
		return
	}
	if body.Mode != store.ChangeModeDirect && body.Mode != store.ChangeModeTwoPerson {
		writeError(w, r, http.StatusBadRequest, "mode must be direct or two_person")
		return
	}
	prev, err := s.db.ChangeApprovalMode(r.Context(), p.TenantID, body.Action)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// gaps-p8 (GC6): "always on" security approvals cannot be switched off
	// action by action; unlocking them is the owner's, on the policy.
	if body.Mode == store.ChangeModeDirect && store.SecurityLockedAction(body.Action) {
		locked, err := s.securityLocked(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if locked {
			writeError(w, r, http.StatusConflict, "security approvals are locked on for this workspace; an owner can unlock them under Rules first")
			return
		}
	}
	// Putting a gate up is any administrator's call. Taking it down is not: an
	// administrator whose retention or kill-switch change was waiting could
	// switch the gate to direct, apply the change alone, and switch it back,
	// leaving only a configure row in the audit log. The gate exists to stop one
	// person acting alone, so only an owner lowers it.
	if prev == store.ChangeModeTwoPerson && body.Mode == store.ChangeModeDirect && p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "change_approval_settings", body.Action,
			map[string]any{"action": body.Action, "from": prev, "to": body.Mode})
		writeError(w, r, http.StatusForbidden, "only an owner can switch a two-person approval off")
		return
	}
	detail := map[string]any{"action": body.Action, "from": prev, "to": body.Mode}
	// H4 / M-8 / CA-2: lowering a gate is at least as hard as using it. The
	// owner proves a fresh second factor and says why; the reason is on the
	// row, beside the step-up that carried it.
	if prev == store.ChangeModeTwoPerson && body.Mode == store.ChangeModeDirect {
		reason, ok := s.requireLoweringStepUp(w, r, p, "change_approval.lower")
		if !ok {
			return
		}
		detail["reason"] = reason
		if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
			detail["step_up"] = stepUp
		}
	}
	if p.ElevationGrantID != uuid.Nil {
		detail["elevation_grant"] = p.ElevationGrantID.String()
	}
	raw, _ := json.Marshal(detail)
	uid := p.UserID
	if err := s.db.SetChangeApprovalMode(r.Context(), p.TenantID, body.Action, body.Mode, p.UserID, store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "change_approval.configure",
		TargetType: "change_approval_settings", TargetID: body.Action, Detail: raw,
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	modes, err := s.db.ChangeApprovalSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"settings": modes})
}

// requireLoweringStepUp is what switching a two-person approval off, or
// loosening an approval rule, asks of the owner: the step-up every
// approval asks of its approver (a fresh second factor and a typed reason)
// -- and the reason even from a credential requireStepUp lets through
// without a factor, so the audit row always says why. It writes the refusal
// itself; on success it returns the reason.
func (s *Server) requireLoweringStepUp(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string) (string, bool) {
	if !s.requireStepUp(w, r, p, action) {
		return "", false
	}
	reason := stepUpReason(r)
	if n := utf8.RuneCountInString(reason); n < stepUpReasonMinLen || n > stepUpReasonMaxLen {
		writeErrorCode(w, r, http.StatusForbidden, "step_up_required",
			"Say why you are lowering this approval; the reason goes in the audit log.",
			map[string]any{"action": action, "factor_fresh": true, "enrolled": true,
				"reason_min_length": stepUpReasonMinLen})
		return "", false
	}
	return reason, true
}

// gatedPermission is the permission whoever approves a gated action must hold:
// the one its direct path demands, except for billing (see below).
func gatedPermission(action string) (rbac.Permission, bool) {
	switch action {
	case store.ChangeActionRetention:
		return rbac.RetentionChange, true
	case store.ChangeActionEnforcementDisable:
		return rbac.EnforcementKillSw, true
	case store.ChangeActionBundlePublish:
		return rbac.PolicyPublish, true
	case store.ChangeActionAgentUpdateStart:
		// Whoever approves a start could have made it (agentupdate.go).
		return rbac.RolloutManage, true
	case store.ChangeActionScriptRunHigh:
		// Whoever approves a high-tier script could have run it (scripts.go).
		return scriptApprovePermission(), true
	case store.ChangeActionPatchExpedite:
		return rbac.PatchApprove, true
	case store.ChangeActionAgentSecretsRotate:
		// Owner-only to ask, like billing, so the approver is held to the
		// level billing's is: approval.configure, an administrator.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionRemoteUnattended:
		// The second person must be able to start a session themselves.
		return rbac.RemoteView, true
	case store.ChangeActionBilling:
		// Not rbac.BillingChange: that is owner-only, and the one who asks for a
		// billing change is an owner, so requiring it of the approver too would
		// leave a workspace with a single owner unable to approve anything. An
		// administrator holds approval.configure, and that is the level the
		// second person has to be at.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionIntegrationChange:
		// gaps-p8 (GC6): an administrator's change, approved by another
		// administrator.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionRoleGrantAdmin:
		// Not asked of the approver: since the round-4 decision any other
		// active human member approves an Owner/Admin grant
		// (role_grant_authority.go), which applies with the requester's
		// authority, checked again then. Listed for what other callers read.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionDiscoveryDelete:
		// PRD 39: deleting discovered files. The one who asks is an
		// administrator (remediation.go); so is the one who approves.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionBreakGlassActivate:
		// The one who asks for the elevation is the analyst (breakglass.request);
		// the second person has to be at least an owner or admin, which is
		// approval.configure, the billing precedent.
		return rbac.ApprovalConfigure, true
	case store.ChangeActionEDRResponse:
		// Cutting a machine off the network through an EDR: the second
		// person must be able to isolate a device themselves.
		return rbac.DeviceIsolate, true
	}
	return "", false
}
