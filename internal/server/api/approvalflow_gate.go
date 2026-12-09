package api

import (
	"context"
	"errors"

	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// flowGate is the approval engine as automation's ApprovalGate (PRD 17 and
// 18 together): an R3 action with no pre-authorisation, and every R4
// action, becomes an "automation_action" request decided under the
// workspace's policy for that type -- stages, SLA, escalation and all --
// with the workflow's author and the run's triggerer excluded from deciding
// it (separation of duties), and the action's recovery plan on the request.
type flowGate struct{ flow *approvalflow.Service }

func (g flowGate) RequestApproval(ctx context.Context, tenantID uuid.UUID, ask automation.ApprovalAsk) (uuid.UUID, error) {
	o := approvalflow.Open{
		RequestType: approvalflow.TypeAutomationAction, Title: ask.Title, Detail: ask.Detail,
		Reason:           "Automation workflow action at risk level " + ask.RiskLevel,
		ExcludedDeciders: ask.ExcludeDeciders, RiskLevel: ask.RiskLevel, RecoveryPlan: ask.RecoveryPlan,
		SourceKind: store.FlowSourceAutomation, RequesterLabel: "automation",
	}
	if ask.RequestedBy != uuid.Nil {
		by := ask.RequestedBy
		o.RequestedBy = &by
	}
	r, err := g.flow.SubmitSystem(ctx, tenantID, o)
	if err != nil {
		return uuid.Nil, err
	}
	return r.ID, nil
}

// connectApprovalsToWorkflows wires the two engines: automation files its
// approvals through this one, a decided automation request resumes or stops
// the run waiting on it, and every decided request is an "approval decided"
// workflow trigger.
func (s *Server) connectApprovalsToWorkflows() {
	if s.flow == nil || s.workflows == nil {
		return
	}
	s.workflows.SetGate(flowGate{flow: s.flow})
	wf := s.workflows
	s.flow.OnDecided(func(ctx context.Context, r store.ApprovalFlowRequest) {
		approved := r.Status == store.FlowApproved || r.Status == store.FlowEmergencyApproved
		var by uuid.UUID
		if r.DecidedBy != nil {
			by = *r.DecidedBy
		}
		if r.SourceKind == store.FlowSourceAutomation {
			if err := wf.OnApprovalDecided(ctx, r.TenantID, r.ID, approved, by); err != nil && !errors.Is(err, automation.ErrNoWaitingRun) {
				s.log.Warn("approval engine: could not resume the waiting workflow run", "request", r.ID, "err", err)
			}
		}
		wf.Fire(ctx, r.TenantID, automation.TriggerApprovalDecided, map[string]any{
			"event_id": r.ID.String(), "request_id": r.ID.String(), "request_type": r.RequestType,
			"approved": approved, "decided_by": by.String(),
		})
	})
}

// Flow is the approval engine the API uses, for main to run its sweep.
func (s *Server) Flow() *approvalflow.Service { return s.flow }
