package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Approvals that carry out what was approved (0630).
//
// A self-service portal request (PRD 40) and the approval engine's own
// request types (PRD 17) used to record a decision and stop. Here an
// approval acts, through the feature that already does the thing:
//
//	USB access, temporary access, a DLP exception  -> exception grants on the
//	    named device (exception_grants, source 'approval'), time-boxed and
//	    revocable like every grant, delivered in the device's signed
//	    exceptions document
//	software                                       -> a self-service catalogue
//	    install request for the device, approved by the approver
//	patch, driver, firmware                        -> the referenced deployment
//	    approved through the patch approval path (ApproveDeployment), with
//	    its own two-person and prerequisite rules
//	configuration change                           -> the referenced baseline
//	    remediation approved (ApproveRemediation)
//	administrative privilege                       -> a just-in-time grant for
//	    the requester, ending on its own (jit_grants)
//
// Each is carried out once (store.ClaimApprovalExecution: a retry or a
// second hook finds the record and does nothing), audited as
// approval.executed with the approver as the actor -- the person whose
// decision made it happen -- and recorded with what it made and when that
// ends. Nothing here widens who may approve: the portal's queue needs
// approval.decide and the engine its policy's stages; this only acts on a
// decision already made. What it cannot do (no device named, a deployment
// the approver created themselves) is recorded as skipped or failed, said
// to the approver, and never half-done.

// approvedAction is one approved request to carry out.
type approvedAction struct {
	Source   string
	SourceID uuid.UUID
	// Kind is the request's kind (portal) or type (engine).
	Kind           string
	RequesterID    *uuid.UUID
	RequesterEmail string
	DeciderID      uuid.UUID
	DeciderEmail   string
	DeviceID       *uuid.UUID
	PolicyID       *uuid.UUID
	Duration       string
	Subject        string
	Detail         map[string]any
}

// execOutcome is what one carry-out did.
type execOutcome struct {
	status     string
	targetType string
	targetIDs  []string
	message    string
	expiresAt  *time.Time
}

func skipped(msg string) execOutcome { return execOutcome{status: store.ExecSkipped, message: msg} }
func failed(msg string) execOutcome  { return execOutcome{status: store.ExecFailed, message: msg} }

// carryOutApproval does what an approval decided, once. It never returns an
// error: what happened is the returned record, which the caller shows.
func (s *Server) carryOutApproval(ctx context.Context, tenantID uuid.UUID, a approvedAction) store.ApprovalExecution {
	by := a.DeciderID
	var byPtr *uuid.UUID
	if by != uuid.Nil {
		byPtr = &by
	}
	exec, claimed, err := s.db.ClaimApprovalExecution(ctx, tenantID, a.Source, a.SourceID, a.Kind, byPtr)
	if err != nil {
		s.log.Warn("approval: could not record carrying out an approval", "err", err, "source", a.Source, "id", a.SourceID)
		return store.ApprovalExecution{Source: a.Source, SourceID: a.SourceID, Action: a.Kind, Status: store.ExecFailed,
			TargetIDs: []string{}, Message: "the server could not record carrying it out; try again"}
	}
	if !claimed {
		return exec
	}
	out := s.performApproval(ctx, tenantID, a)
	if out.targetIDs == nil {
		out.targetIDs = []string{}
	}
	exec, err = s.db.FinishApprovalExecution(ctx, tenantID, a.Source, a.SourceID, out.status, out.targetType,
		out.targetIDs, out.message, out.expiresAt)
	if err != nil {
		s.log.Warn("approval: could not record the outcome", "err", err, "source", a.Source, "id", a.SourceID)
	}
	detail, _ := json.Marshal(map[string]any{
		"source": a.Source, "source_id": a.SourceID.String(), "kind": a.Kind, "status": out.status,
		"target_type": out.targetType, "target_ids": out.targetIDs, "message": out.message,
		"expires_at": out.expiresAt, "requested_by": a.RequesterEmail, "approved_by": a.DeciderEmail,
	})
	result := "success"
	if out.status != store.ExecDone {
		result = "failed"
	}
	// The approver is the actor: their decision is why it happened.
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenantID, ActorID: byPtr, ActorEmail: a.DeciderEmail,
		Action: "approval.executed", TargetType: a.Source, TargetID: a.SourceID.String(),
		Detail: detail, Result: result,
	}); err != nil {
		s.log.Warn("approval: could not audit carrying out an approval", "err", err)
	}
	return exec
}

func (s *Server) performApproval(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	switch a.Kind {
	// The portal's kinds and the engine's types share the names usb_access
	// and dlp_exception (store.ServiceRequestUSB, store.ServiceRequestException).
	case approvalflow.TypeUSBAccess, approvalflow.TypeDLPException, approvalflow.TypeTemporaryAccess:
		return s.approvedGrant(ctx, tenantID, a)
	case store.ServiceRequestSoftware:
		return s.approvedSoftware(ctx, tenantID, a)
	case approvalflow.TypePatch, approvalflow.TypeDriver, approvalflow.TypeFirmware:
		return s.approvedDeployment(ctx, tenantID, a)
	case approvalflow.TypeConfigChange:
		return s.approvedBaselineRemediation(ctx, tenantID, a)
	case approvalflow.TypeAdminPrivilege:
		return s.approvedJIT(ctx, tenantID, a)
	}
	return skipped("this kind of request records the decision only; there is nothing for the server to carry out")
}

// grantDuration is the exception time box for a requested duration. A
// device exception runs at most a week (exceptionDurations); a longer ask is
// granted for the week and the person asks again, so no exception is ever
// open-ended.
func grantDuration(d string) (string, string) {
	switch strings.TrimSpace(d) {
	case "1h", "1d", "1w":
		return d, ""
	case "", "24h":
		return "1d", ""
	case "7d":
		return "1w", ""
	}
	return "1w", "Granted for one week, the longest a device exception runs; ask again to extend it."
}

// approvedGrant makes the exception grants for USB access, temporary access
// or a DLP exception: on the named device, for the named policy -- or, for
// USB access naming none, for every enabled device-control rule that blocks
// or restricts a device.
func (s *Server) approvedGrant(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	if a.DeviceID == nil {
		return skipped("The request named no device, so no exception was granted. Ask the person which computer it is for, then grant it from the device's page.")
	}
	var policies []uuid.UUID
	switch {
	case a.PolicyID != nil:
		policies = []uuid.UUID{*a.PolicyID}
	case a.Kind == store.ServiceRequestUSB || a.Kind == approvalflow.TypeUSBAccess:
		rules, err := s.db.ListDeviceControlRules(ctx, tenantID)
		if err != nil {
			return failed("the device-control rules could not be read")
		}
		for _, r := range rules {
			if r.Enabled && r.Rule.Action != policy.DeviceAllow {
				policies = append(policies, r.PolicyID)
			}
		}
		if len(policies) == 0 {
			return skipped("No enabled device-control rule restricts USB devices, so there was nothing to grant an exception to.")
		}
	default:
		return skipped("The request named no policy, so no exception was granted.")
	}
	duration, note := grantDuration(a.Duration)
	grants, err := s.db.CreateApprovedGrants(ctx, tenantID, store.ApprovedGrant{
		DeviceID: *a.DeviceID, PolicyIDs: policies, Duration: duration, By: a.DeciderID,
	}, time.Now().UTC())
	if err != nil {
		return failed("The exception could not be granted: the device or policy is no longer this workspace's.")
	}
	out := execOutcome{status: store.ExecDone, targetType: "exception_grant", message: note}
	for _, g := range grants {
		out.targetIDs = append(out.targetIDs, g.ID.String())
		exp := g.ExpiresAt
		out.expiresAt = &exp
	}
	if out.message == "" {
		out.message = fmt.Sprintf("Exception granted on the device for %d polic%s until it expires.", len(grants), pluralOf(len(grants), "y", "ies"))
	}
	return out
}

func pluralOf(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// approvedSoftware files the self-service catalogue install for the named
// device and approves it as the approver. The app is the one the request
// names: an app id in the detail or as the subject, else a published app
// whose name is the subject.
func (s *Server) approvedSoftware(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	if s.patch == nil {
		return failed("software deployment is not available on this server")
	}
	if a.DeviceID == nil {
		return skipped("The request named no device, so nothing was installed. Ask the person which computer it is for.")
	}
	appID, ok := detailUUID(a.Detail, "app_id")
	if !ok {
		apps, err := s.patch.ListApps(ctx, tenantID)
		if err != nil {
			return failed("the self-service catalogue could not be read")
		}
		subject := strings.TrimSpace(a.Subject)
		for _, app := range apps {
			if app.RetiredAt == nil && (app.ID.String() == strings.ToLower(subject) || strings.EqualFold(app.Name, subject)) {
				appID, ok = app.ID, true
				break
			}
		}
	}
	if !ok {
		return skipped("No app published in the self-service catalogue is named \"" + a.Subject + "\". Publish it, then ask the person to request it again.")
	}
	req, err := s.patch.RequestApp(ctx, tenantID, *a.DeviceID, appID, a.RequesterEmail, "self-service portal request "+a.SourceID.String())
	if err != nil {
		return failed("The install could not be requested: " + patchMessage(err))
	}
	if req.State == "pending" {
		if req, err = s.patch.DecideAppRequest(ctx, tenantID, a.DeciderEmail, req.ID, true, "approved in the self-service portal"); err != nil {
			return failed("The install was requested but could not be approved: " + patchMessage(err))
		}
	}
	return execOutcome{status: store.ExecDone, targetType: "catalogue_request", targetIDs: []string{req.ID.String()},
		message: "Install requested from the self-service catalogue; deployment " + req.DeploymentID + "."}
}

// approvedDeployment approves the deployment a patch, driver or firmware
// request references, through the patch approval path: the approver is one
// of the deployment's approvers, with every rule that path keeps (never the
// deployment's own creator; prerequisites first).
func (s *Server) approvedDeployment(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	if s.patch == nil {
		return failed("patching is not available on this server")
	}
	id := detailString(a.Detail, "deployment_id")
	if id == "" {
		return skipped("The request referenced no deployment (detail.deployment_id), so nothing was approved.")
	}
	d, err := s.patch.ApproveDeployment(ctx, tenantID, a.DeciderEmail, id, "approved through approval request "+a.SourceID.String())
	if err != nil {
		return failed("The deployment could not be approved: " + patchMessage(err))
	}
	return execOutcome{status: store.ExecDone, targetType: "deployment", targetIDs: []string{d.DeploymentID},
		message: "Deployment " + d.DeploymentID + " approved; it is now " + d.State + "."}
}

// approvedBaselineRemediation approves the baseline remediation a
// configuration change references: the rule, the action and the devices.
// A rollback is approved the same way, so it is reversible as the baseline
// feature is.
func (s *Server) approvedBaselineRemediation(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	ruleID, action := detailString(a.Detail, "rule_id"), detailString(a.Detail, "action")
	var devices []uuid.UUID
	if raw, ok := a.Detail["device_ids"].([]any); ok {
		for _, v := range raw {
			if str, ok := v.(string); ok {
				if id, err := uuid.Parse(str); err == nil {
					devices = append(devices, id)
				}
			}
		}
	}
	if ruleID == "" || action == "" || len(devices) == 0 {
		return skipped("The request referenced no baseline remediation (detail.rule_id, action and device_ids), so nothing was approved.")
	}
	value := 0
	if v, ok := a.Detail["value"].(float64); ok {
		value = int(v)
	}
	rs, err := s.db.ApproveRemediation(ctx, tenantID, a.DeciderEmail, ruleID, action,
		"approved through approval request "+a.SourceID.String(), devices, value)
	if err != nil {
		return failed("The baseline remediation could not be approved: " + strings.TrimPrefix(err.Error(), "store: "))
	}
	out := execOutcome{status: store.ExecDone, targetType: "baseline_remediation"}
	for _, r := range rs {
		out.targetIDs = append(out.targetIDs, r.ID.String())
	}
	out.message = fmt.Sprintf("Baseline remediation approved for %d device%s; each applies it at its next check-in.", len(rs), pluralOf(len(rs), "", "s"))
	return out
}

// approvedJIT gives the requester the just-in-time grant an administrative
// privilege request asked for (detail kind, target, minutes), under the
// same rules as /api/v1/jit/requests: a role above their own or a
// grantable permission, for a bounded time, never to an owner, an auditor
// or a portal (employee) account.
func (s *Server) approvedJIT(ctx context.Context, tenantID uuid.UUID, a approvedAction) execOutcome {
	if a.RequesterID == nil {
		return skipped("The request has no requester to grant access to.")
	}
	pp := jitParams{Kind: detailString(a.Detail, "kind"), Target: detailString(a.Detail, "target")}
	if m, ok := a.Detail["minutes"].(float64); ok {
		pp.Minutes = int(m)
	}
	if pp.Minutes == 0 {
		pp.Minutes = jitDefaultMinutes
	}
	if err := validateJIT(pp); err != nil {
		return skipped("The request did not say what access to grant (detail kind, target, minutes): " + err.Error())
	}
	var g store.JITGrant
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var role string
		var disabled bool
		if err := tx.QueryRow(ctx, `select role, disabled from users where id = $1`, *a.RequesterID).Scan(&role, &disabled); err != nil {
			return errors.New("the requester no longer exists")
		}
		if disabled || role == "auditor" || role == "owner" || role == roleEmployee {
			return errors.New("the requester's account cannot hold elevated access")
		}
		if pp.Kind == store.JITKindRole && jitRoleRank(pp.Target) <= jitRoleRank(role) {
			return errors.New("that role is not above the requester's own")
		}
		now := time.Now()
		sid, by := a.SourceID, a.DeciderID
		g = store.JITGrant{
			TenantID: tenantID, ID: store.NewID(), UserID: *a.RequesterID, Kind: pp.Kind, Target: pp.Target,
			Reason: "approval request " + a.SourceID.String(), ApprovalID: &sid, ApprovedBy: &by,
			StartsAt: now, ExpiresAt: now.Add(time.Duration(pp.Minutes) * time.Minute),
		}
		if err := s.db.InsertJITGrantTx(ctx, tx, g); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"kind": pp.Kind, "target": pp.Target, "minutes": pp.Minutes, "expires_at": g.ExpiresAt,
			"approved_by": a.DeciderEmail, "approval_request": a.SourceID.String(),
		})
		_, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: tenantID, ActorID: a.RequesterID, ActorEmail: a.RequesterEmail,
			Action: "jit.grant", TargetType: "jit_grant", TargetID: g.ID.String(), Detail: detail,
		})
		return err
	})
	if err != nil {
		return failed("Just-in-time access was not granted: " + err.Error())
	}
	exp := g.ExpiresAt
	return execOutcome{status: store.ExecDone, targetType: "jit_grant", targetIDs: []string{g.ID.String()},
		expiresAt: &exp, message: fmt.Sprintf("Just-in-time %s %s granted for %d minutes.", pp.Kind, pp.Target, pp.Minutes)}
}

// patchMessage is a patch error as a sentence for the approver.
func patchMessage(err error) string {
	msg := err.Error()
	for _, p := range []string{"patch: not found: ", "patch: conflict: ", "patch: invalid: ", "patch: forbidden: ", "patch: "} {
		msg = strings.TrimPrefix(msg, p)
	}
	if errors.Is(err, patchsvc.ErrNotFound) && msg == "" {
		return "not found"
	}
	return msg
}

func detailString(d map[string]any, key string) string {
	if v, ok := d[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func detailUUID(d map[string]any, key string) (uuid.UUID, bool) {
	id, err := uuid.Parse(detailString(d, key))
	return id, err == nil
}

// --- The two sources ----------------------------------------------------------

// carryOutServiceRequest acts on an approved portal request.
func (s *Server) carryOutServiceRequest(ctx context.Context, tenantID uuid.UUID, r store.ServiceRequest, deciderEmail string) store.ApprovalExecution {
	requester := r.RequesterID
	var decider uuid.UUID
	if r.DecidedBy != nil {
		decider = *r.DecidedBy
	}
	return s.carryOutApproval(ctx, tenantID, approvedAction{
		Source: store.ExecSourceServiceRequest, SourceID: r.ID, Kind: r.Kind,
		RequesterID: &requester, RequesterEmail: r.RequesterEmail, DeciderID: decider, DeciderEmail: deciderEmail,
		DeviceID: r.DeviceID, PolicyID: r.PolicyID, Duration: r.Duration, Subject: r.Subject,
	})
}

// connectApprovalsToActions carries out an approved native engine request
// (one with no source flow of its own: a change or an endpoint request
// applies its own decision). Registered from New.
func (s *Server) connectApprovalsToActions() {
	if s.flow == nil {
		return
	}
	s.flow.OnDecided(func(ctx context.Context, r store.ApprovalFlowRequest) {
		if r.SourceKind != store.FlowSourceNative {
			return
		}
		if r.Status != store.FlowApproved && r.Status != store.FlowEmergencyApproved {
			return
		}
		s.carryOutApproval(ctx, r.TenantID, flowAction(r))
	})
}

// flowAction is what an approved native request asks for, from its detail:
// device_id, policy_id and duration for an exception; deployment_id for a
// patch, driver or firmware; rule_id, action, device_ids (and value) for a
// configuration change; kind, target and minutes for an administrative
// privilege.
func flowAction(r store.ApprovalFlowRequest) approvedAction {
	var detail map[string]any
	_ = json.Unmarshal(r.Detail, &detail)
	if detail == nil {
		detail = map[string]any{}
	}
	a := approvedAction{
		Source: store.ExecSourceApprovalFlow, SourceID: r.ID, Kind: r.RequestType,
		RequesterID: r.RequestedBy, RequesterEmail: r.RequestedByEmail, DeciderEmail: r.DecidedByEmail,
		Duration: detailString(detail, "duration"), Subject: r.Title, Detail: detail,
	}
	if r.DecidedBy != nil {
		a.DeciderID = *r.DecidedBy
	}
	if id, ok := detailUUID(detail, "device_id"); ok {
		a.DeviceID = &id
	}
	if id, ok := detailUUID(detail, "policy_id"); ok {
		a.PolicyID = &id
	}
	return a
}
