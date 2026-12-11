package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// gaps-p8, GC6: approval policy breadth.
//
//	GET /api/v1/change-approvals/policy   deciders, approval admins, auditors
//	PUT /api/v1/change-approvals/policy   approval.configure
//	    {expiry_hours?: 24|72|168, publish_scope?: "all_rings"|"beyond_pilot",
//	     security_locked?: bool, notify_roles?: "owners_admins"|"owners"}
//
// Loosening a rule -- unlocking the security approvals, or narrowing publish
// approval to widening past the pilot ring -- is the owner's alone, the same
// rule handlePutChangeSettings applies to switching a two-person mode off.
//
// Two actions are added to the two-person list, both applied by replaying
// the original request as the approver once a second person approves:
//
//   - role.grant_admin: making someone an Owner or Admin, by role change or
//     by invitation;
//   - integration.change: saving or removing a SIEM destination, a
//     ticketing destination or a playbook, and a ticketing destination's
//     options (what its tickets carry, real names among it).
//
// The replayed request body is sealed under the deployment key before it is
// stored, because a SIEM or ticketing body can carry a token.

func (s *Server) p8ApprovalRoutes() {
	s.changes.SetNotifier(s.notify)
	s.changes.SetApproverLister(s.grantAdminNotifyList)
	s.registerReplayExecutor(store.ChangeActionRoleGrantAdmin)
	s.registerReplayExecutor(store.ChangeActionIntegrationChange)
	s.registerWidenExecutor()
	s.mux.Handle("GET /api/v1/change-approvals/policy", s.authenticated(s.handleGetChangePolicy))
	s.mux.Handle("PUT /api/v1/change-approvals/policy", s.authenticated(s.handlePutChangePolicy))
}

// changePolicyRoute is one notification route that carries the "waiting for
// approval" notice. Only its kind and state: a Slack URL is a credential.
type changePolicyRoute struct {
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
	Failing bool   `json:"failing"`
}

func (s *Server) handleGetChangePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.changeReader(w, r)
	if !ok {
		return
	}
	policy, err := s.db.GetChangeApprovalPolicy(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	routes, err := s.db.ListNotificationRoutes(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	carried := []changePolicyRoute{}
	for _, rt := range routes {
		for _, e := range rt.Events {
			if e == string(notify.ChangeApprovalRequested) {
				carried = append(carried, changePolicyRoute{Kind: rt.Kind, Enabled: rt.Enabled, Failing: rt.Failing})
				break
			}
		}
	}
	sort.Slice(carried, func(i, j int) bool { return carried[i].Kind < carried[j].Kind })
	approvers, err := s.db.ChangeApprovers(r.Context(), p.TenantID, policy.NotifyRoles == store.NotifyOwners, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Who could be the second person on an Owner/Admin grant this caller
	// asked for: every other active human console member (round 4).
	others, err := s.db.GrantAdminApprovers(r.Context(), p.TenantID, []uuid.UUID{p.UserID}, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"grant_admin_approvers": len(others),
		"policy":                policy,
		// Routes that carry change_approval.requested; each approver also
		// gets the feed and the email their own notification settings ask
		// for.
		"routes": carried,
		// How many people (other than the caller) would be told today.
		"approvers": len(approvers),
		"kind":      string(notify.ChangeApprovalRequested),
	})
}

type changePolicyBody struct {
	ExpiryHours    *int    `json:"expiry_hours"`
	PublishScope   *string `json:"publish_scope"`
	SecurityLocked *bool   `json:"security_locked"`
	NotifyRoles    *string `json:"notify_roles"`
}

func (s *Server) handlePutChangePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	var body changePolicyBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if body.ExpiryHours == nil && body.PublishScope == nil && body.SecurityLocked == nil && body.NotifyRoles == nil {
		writeError(w, r, http.StatusBadRequest, "nothing to change")
		return
	}
	if body.ExpiryHours != nil && !store.ValidExpiryHours(*body.ExpiryHours) {
		writeError(w, r, http.StatusBadRequest, "expiry_hours must be 24, 72 or 168")
		return
	}
	if body.PublishScope != nil && *body.PublishScope != store.PublishScopeAllRings && *body.PublishScope != store.PublishScopeBeyondPilot {
		writeError(w, r, http.StatusBadRequest, "publish_scope must be all_rings or beyond_pilot")
		return
	}
	if body.NotifyRoles != nil && *body.NotifyRoles != store.NotifyOwnersAdmins && *body.NotifyRoles != store.NotifyOwners {
		writeError(w, r, http.StatusBadRequest, "notify_roles must be owners_admins or owners")
		return
	}
	prev, err := s.db.GetChangeApprovalPolicy(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	loosens := (body.SecurityLocked != nil && !*body.SecurityLocked && prev.SecurityLocked) ||
		(body.PublishScope != nil && *body.PublishScope == store.PublishScopeBeyondPilot &&
			prev.PublishScope != store.PublishScopeBeyondPilot)
	if loosens && p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "change_approval_policy", "", map[string]any{
			"security_locked": body.SecurityLocked, "publish_scope": body.PublishScope,
		})
		writeError(w, r, http.StatusForbidden, "only an owner can loosen an approval rule")
		return
	}
	// H4 / CA-2: loosening a rule asks what switching a gate off asks: a
	// fresh second factor and a reason, recorded on the row.
	var detail map[string]any
	if loosens {
		reason, ok := s.requireLoweringStepUp(w, r, p, "change_approval.policy_loosen")
		if !ok {
			return
		}
		detail = map[string]any{"reason": reason}
	}
	_, after, err := s.db.SetChangeApprovalPolicy(r.Context(), p.TenantID, store.ChangeApprovalPolicyChange{
		ExpiryHours: body.ExpiryHours, PublishScope: body.PublishScope,
		SecurityLocked: body.SecurityLocked, NotifyRoles: body.NotifyRoles,
	}, p.UserID, func(before, after store.ChangeApprovalPolicy) store.AuditEntry {
		return s.p8AuditEntry(r, p, "change_approval.policy", "change_approval_policy", "", detail,
			changePolicyView(before), changePolicyView(after))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policy": after})
}

func changePolicyView(p store.ChangeApprovalPolicy) map[string]any {
	return map[string]any{
		"expiry_hours": p.ExpiryHours, "publish_scope": p.PublishScope,
		"security_locked": p.SecurityLocked, "notify_roles": p.NotifyRoles,
	}
}

// securityLocked reports whether the workspace locked the security
// approvals on; handlePutChangeSettings refuses to switch them off.
func (s *Server) securityLocked(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	pol, err := s.db.GetChangeApprovalPolicy(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return pol.SecurityLocked, nil
}

// grantAdminNotifyList is who is told an Owner/Admin grant waits: the people
// the policy names (Owners and Admins, or Owners only) among those who may
// approve it, and when that leaves nobody -- a single-owner workspace whose
// owner asked -- every other member who may approve it, so a request is
// never filed with nobody told. Other actions keep the policy's own list.
func (s *Server) grantAdminNotifyList(ctx context.Context, a store.ChangeApproval, policy store.ChangeApprovalPolicy) ([]uuid.UUID, string, bool, error) {
	if a.Action != store.ChangeActionRoleGrantAdmin {
		return nil, "", false, nil
	}
	roles := []string{"owner", "admin"}
	if policy.NotifyRoles == store.NotifyOwners {
		roles = []string{"owner"}
	}
	ids, err := s.grantAdminApprovers(ctx, a.TenantID, a, roles)
	if err != nil {
		return nil, "", true, err
	}
	if len(ids) == 0 {
		if ids, err = s.grantAdminApprovers(ctx, a.TenantID, a, nil); err != nil {
			return nil, "", true, err
		}
	}
	return ids, "another member of this workspace", true, nil
}

/* --- Replayed changes: role grants and integrations ----------------------- */

// replayRoute is one request a gated change replays once approved.
type replayRoute struct {
	method  string
	path    string // with {name} placeholders
	handler func(*Server) http.HandlerFunc
}

var replayRoutes = map[string]replayRoute{
	"user.role":         {http.MethodPatch, "/api/v1/users/{id}", func(s *Server) http.HandlerFunc { return s.handleChangeRole }},
	"invitation.create": {http.MethodPost, "/api/v1/invitations", func(s *Server) http.HandlerFunc { return s.handleCreateInvitations }},
	"siem.put":          {http.MethodPut, "/api/v1/siem", func(s *Server) http.HandlerFunc { return s.handlePutSIEMDestination }},
	"siem.delete":       {http.MethodDelete, "/api/v1/siem/{name}", func(s *Server) http.HandlerFunc { return s.handleDeleteSIEMDestination }},
	"mdm.put":           {http.MethodPut, "/api/v1/mdm", func(s *Server) http.HandlerFunc { return s.handlePutMDM }},
	"mdm.delete":        {http.MethodDelete, "/api/v1/mdm", func(s *Server) http.HandlerFunc { return s.handleDeleteMDM }},
	"vectors.put":       {http.MethodPut, "/api/v1/vectors", func(s *Server) http.HandlerFunc { return s.handlePutVectors }},
	"vectors.delete":    {http.MethodDelete, "/api/v1/vectors", func(s *Server) http.HandlerFunc { return s.handleDeleteVectors }},
	"saas.put":          {http.MethodPut, "/api/v1/saas", func(s *Server) http.HandlerFunc { return s.handlePutSaaS }},
	"saas.delete":       {http.MethodDelete, "/api/v1/saas", func(s *Server) http.HandlerFunc { return s.handleDeleteSaaS }},
	"aitier.put":        {http.MethodPut, "/api/v1/ai-host-tiers", func(s *Server) http.HandlerFunc { return s.handlePutAIHostTiers }},
	"aitier.read":       {http.MethodPost, "/api/v1/ai-host-tiers/read", func(s *Server) http.HandlerFunc { return s.handleReadAIHostTiers }},
	"ticketing.put":     {http.MethodPut, "/api/v1/ticketing", func(s *Server) http.HandlerFunc { return s.handlePutTicketingDestination }},
	"ticketing.delete":  {http.MethodDelete, "/api/v1/ticketing/{name}", func(s *Server) http.HandlerFunc { return s.handleDeleteTicketingDestination }},
	"ticketing.options": {http.MethodPut, "/api/v1/ticketing/{name}/options", func(s *Server) http.HandlerFunc { return s.handlePutTicketingOptions }},
	"tools.put":         {http.MethodPut, "/api/v1/integrations/tools", func(s *Server) http.HandlerFunc { return s.handlePutTool }},
	"tools.delete":      {http.MethodDelete, "/api/v1/integrations/tools/{name}", func(s *Server) http.HandlerFunc { return s.handleDeleteTool }},
	"connector.create":  {http.MethodPost, "/api/v1/connectors", func(s *Server) http.HandlerFunc { return s.handleCreateConnector }},
	"connector.update":  {http.MethodPut, "/api/v1/connectors/{id}", func(s *Server) http.HandlerFunc { return s.handleUpdateConnector }},
	"connector.delete":  {http.MethodDelete, "/api/v1/connectors/{id}", func(s *Server) http.HandlerFunc { return s.handleDeleteConnector }},
	"playbook.create":   {http.MethodPost, "/api/v1/playbooks", func(s *Server) http.HandlerFunc { return s.handleCreatePlaybook }},
	"playbook.update":   {http.MethodPut, "/api/v1/playbooks/{id}", func(s *Server) http.HandlerFunc { return s.handleUpdatePlaybook }},
	"playbook.delete":   {http.MethodDelete, "/api/v1/playbooks/{id}", func(s *Server) http.HandlerFunc { return s.handleDeletePlaybook }},
	// M1: every other way of making an Owner or Admin. The last four are
	// not routes anyone can call: they exist only to be replayed once a
	// second person approves (admin_grants.go).
	"service_account.create": {http.MethodPost, "/api/v1/service-accounts", func(s *Server) http.HandlerFunc { return s.handleCreateServiceAccount }},
	"api_key.account":        {http.MethodPost, "/api/v1/api-keys/account", func(s *Server) http.HandlerFunc { return s.handleApplyAPIKeyAccount }},
	"oidc.default_role":      {http.MethodPut, "/api/v1/auth/oidc/default-role", func(s *Server) http.HandlerFunc { return s.handleApplyOIDCDefaultRole }},
	"saml.roles":             {http.MethodPut, "/api/v1/auth/saml/roles", func(s *Server) http.HandlerFunc { return s.handleApplySAMLRoles }},
	"scim.group_role":        {http.MethodPut, "/scim/v2/Groups/{id}/role", func(s *Server) http.HandlerFunc { return s.handleApplySCIMGroupRole }},
	// N7: a custom role with admin-level permissions, given to someone below
	// Admin, directly or by adding the permissions to a role they hold.
	"rbac.user_roles":  {http.MethodPut, "/api/v1/rbac/users/{id}/roles", func(s *Server) http.HandlerFunc { return s.handleSetUserRBACRoles }},
	"rbac.role_update": {http.MethodPut, "/api/v1/rbac/roles/{name}", func(s *Server) http.HandlerFunc { return s.handleUpdateRBACRole }},
}

// replayParams is a gated request, stored to be replayed.
type replayParams struct {
	Route      string            `json:"route"`
	PathValues map[string]string `json:"path_values,omitempty"`
	// Sealed is the request body sealed under the deployment key, base64.
	Sealed string `json:"sealed,omitempty"`
	// Summary is what the queue shows: "save SIEM destination splunk".
	Summary string `json:"summary"`
	// Plain is the body unsealed, for a change whose body carries nothing
	// secret (a role, a group mapping). Used when Sealed is empty.
	Plain json.RawMessage `json:"plain,omitempty"`
	// Role is the role a role grant asks for, readable without opening the
	// body, so the Members page can say what is waiting.
	Role string `json:"role,omitempty"`
	// Via is where an Owner or Admin grant came from when it was not asked
	// for in the console: "oidc", "saml" or "scim" (M1).
	Via string `json:"via,omitempty"`
	// Basis fingerprints the facts that led a sign-in or SCIM push to file
	// an Owner or Admin grant (which group membership, since when), so a
	// refused request is not filed again for the same facts until they
	// change or a cool-off passes (final review 2, NEW-M1). Empty for a
	// change asked for in the console.
	Basis string `json:"basis,omitempty"`
	// CustomRoles are the custom roles a held assignment (rbac.user_roles)
	// adds, readable without opening the sealed body, so the Roles page can
	// mark them as waiting (M-5).
	CustomRoles []string `json:"custom_roles,omitempty"`
	// Invitees are the addresses a held Owner or Admin invitation would
	// invite, readable without opening the sealed body, so the Members page
	// can show the invitation as waiting.
	Invitees []string `json:"invitees,omitempty"`
	// Facts say what the change does, from the request's safe fields only
	// (replayFacts): never a secret, never the sealed body. The approver
	// reads them; the replay does not.
	Facts []replayFact `json:"facts,omitempty"`
}

type replayKey struct{}

// replayAuditKey carries who approved a replayed change and whose authority
// it applies with, so the replayed handler's own audit row says so: the row
// is attributed to the authority it ran as (the requester for a console
// Owner/Admin grant), and the step-up on it is the approver's, not theirs
// (Govern/Admin live test D3).
type replayAuditKey struct{}

type replayAudit struct {
	approvalID     uuid.UUID
	requestedBy    string
	approvedBy     string
	authorityEmail string
}

// withReplayAudit adds, on a replayed change, the approval it came from, who
// asked, who approved it and whose authority it applied with. Outside a
// replay, detail comes back as it was. The caller's map is never mutated.
func withReplayAudit(ctx context.Context, detail map[string]any) map[string]any {
	ra, ok := ctx.Value(replayAuditKey{}).(replayAudit)
	if !ok {
		return detail
	}
	out := make(map[string]any, len(detail)+4)
	for k, v := range detail {
		out[k] = v
	}
	out["change_approval"] = ra.approvalID.String()
	out["requested_by"] = ra.requestedBy
	out["approved_by"] = ra.approvedBy
	out["applied_with_authority_of"] = ra.authorityEmail
	return out
}

// replayApprover is the approver of the change being replayed, or "".
func replayApprover(ctx context.Context) string {
	ra, _ := ctx.Value(replayAuditKey{}).(replayAudit)
	return ra.approvedBy
}

// replaying reports whether this request is an approved change being
// replayed, which the gate lets through.
func replaying(ctx context.Context) bool {
	v, _ := ctx.Value(replayKey{}).(bool)
	return v
}

// maxReplayBody bounds a stored body; every gated handler's own limit is
// below it.
const maxReplayBody = 64 << 10

// p8GateReplay is the hook a gated handler calls once it has checked the
// caller may act. It returns true when it has answered: the action's mode
// is two_person, so the request was stored for a second person (202), or
// storing it failed. body is the request body when the handler has already
// read it; nil reads (and restores) r.Body.
func (s *Server) p8GateReplay(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action, route string,
	pathValues map[string]string, body []byte, summary string) bool {
	return s.p8GateReplayParams(w, r, p, action, replayParams{Route: route, PathValues: pathValues, Summary: summary}, body)
}

// p8GateReplayParams is p8GateReplay with the stored params given whole, so
// a role grant can record the role beside the sealed body.
func (s *Server) p8GateReplayParams(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string,
	rp replayParams, body []byte) bool {
	return s.p8GateReplayForced(w, r, p, action, rp, body, false)
}

// p8GateReplayForced is p8GateReplayParams with a way to require a second
// person whatever the workspace's mode for the action is: an emergency agent
// update start always needs one, as an emergency policy publish does.
func (s *Server) p8GateReplayForced(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string,
	rp replayParams, body []byte, force bool) bool {
	summary := rp.Summary
	if replaying(r.Context()) {
		return false
	}
	mode, err := s.changes.Mode(r.Context(), p.TenantID, action)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if mode != store.ChangeModeTwoPerson && !force {
		return false
	}
	if body == nil && r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxReplayBody+1))
		if err != nil || len(b) > maxReplayBody {
			writeError(w, r, http.StatusBadRequest, "malformed body")
			return true
		}
		body = b
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable,
			"this change needs a second person, and holding it for them needs a key encryption key on this deployment")
		return true
	}
	sealed, err := s.sealer.Seal(r.Context(), body)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	reason := strings.TrimSpace(r.Header.Get("X-Change-Reason"))
	if len(reason) < changeapproval.MinReasonLen {
		reason = "Proposed from the console: " + summary
	}
	rp.Sealed = base64.StdEncoding.EncodeToString(sealed)
	if rp.Facts == nil {
		rp.Facts = s.replayFacts(r.Context(), p.TenantID, rp.Route, rp.PathValues, body)
	}
	a, err := s.changes.Request(r.Context(), p, action, rp, reason)
	if err != nil {
		s.changeError(w, r, err)
		return true
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
		"message": heldMessage(action),
	})
	return true
}

// heldMessage is what a 202 says about who has to approve the held change:
// for an Owner/Admin grant any other member of the workspace (round 4),
// for an integration change a second Owner or Admin.
func heldMessage(action string) string {
	if action == store.ChangeActionRoleGrantAdmin {
		return "This change needs another member of this workspace to approve it. It applies when they do."
	}
	return "This change needs a second Owner or Admin to approve it. It applies when they do."
}

// registerReplayExecutor installs the executor that replays a stored request
// as the approver, after the approval commits. The handler runs every one of
// its own checks again against the state at that moment and as the approver
// -- so an approver who could not have made the change refuses it, and a
// change that no longer applies fails as approved_apply_failed.
func (s *Server) registerReplayExecutor(action string) {
	s.changes.Register(action, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var rp replayParams
			if err := json.Unmarshal(raw, &rp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if _, ok := replayRoutes[rp.Route]; !ok {
				return fmt.Errorf("%w: unknown change", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var rp replayParams
			if err := json.Unmarshal(a.Params, &rp); err != nil {
				return err
			}
			route := replayRoutes[rp.Route]
			var body []byte
			if rp.Sealed != "" {
				if s.sealer == nil {
					return errors.New("no key encryption key is configured to open the stored change")
				}
				raw, err := base64.StdEncoding.DecodeString(rp.Sealed)
				if err != nil {
					return err
				}
				if body, err = s.sealer.Open(ctx, raw); err != nil {
					return err
				}
			} else if len(rp.Plain) > 0 {
				body = rp.Plain
			}
			path := route.path
			for k, v := range rp.PathValues {
				path = strings.ReplaceAll(path, "{"+k+"}", v)
			}
			// An Owner/Admin grant applies with its requester's authority
			// unless it was held from a sign-in (replayAuthority); anything
			// else as the approver.
			authority, authorityName, err := s.replayAuthority(ctx, approver, a)
			if err != nil {
				return err
			}
			ctx = context.WithValue(tenancy.WithPrincipal(ctx, authority), replayKey{}, true)
			ctx = context.WithValue(ctx, replayAuditKey{}, replayAudit{
				approvalID: a.ID, requestedBy: a.RequestedByEmail,
				approvedBy: approver.Email, authorityEmail: authorityName,
			})
			req, err := http.NewRequestWithContext(ctx, route.method, path, bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			req.ContentLength = int64(len(body))
			for k, v := range rp.PathValues {
				req.SetPathValue(k, v)
			}
			rec := &captureWriter{header: http.Header{}, code: http.StatusOK}
			route.handler(s)(rec, req)
			if rec.code >= 400 {
				return errors.New(rec.message())
			}
			return nil
		},
	})
}

/* --- Ring-scoped policy approval: widening past the pilot ring ------------ */

// widenParams is a request to widen a policy rollout past the pilot ring,
// when the workspace approves publishes beyond the pilot ring only.
type widenParams struct {
	RolloutID     string `json:"rollout_id"`
	BundleVersion int64  `json:"bundle_version"`
}

// publishBeyondPilot reports whether policy publishes in this workspace
// start on the pilot ring directly and need a second person only to widen:
// bundle.publish is two-person and the policy's scope is beyond_pilot.
func (s *Server) publishBeyondPilot(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	mode, err := s.changes.Mode(ctx, tenantID, store.ChangeActionBundlePublish)
	if err != nil || mode != store.ChangeModeTwoPerson {
		return false, err
	}
	pol, err := s.db.GetChangeApprovalPolicy(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return pol.PublishScope == store.PublishScopeBeyondPilot, nil
}

// gateWiden is called by the promote handler. A rollout still on the pilot
// ring, in a workspace that approves widening only, is stored as a
// bundle.publish request instead of being widened: 202. It returns true when
// it has answered.
//
// Only the one-ring promote is gated here: promote-all refuses on the pilot
// ring by itself (rollout/rings.go), so a rollout still there is only ever
// widened one ring at a time, and that is what an approval replays.
func (s *Server) gateWiden(w http.ResponseWriter, r *http.Request, p tenancy.Principal, ro store.Rollout) bool {
	if replaying(r.Context()) || ro.Ring != store.RingInternal {
		return false
	}
	gated, err := s.publishBeyondPilot(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !gated {
		return false
	}
	reason := strings.TrimSpace(r.Header.Get("X-Change-Reason"))
	if len(reason) < changeapproval.MinReasonLen {
		reason = fmt.Sprintf("Widen policy bundle v%d past the pilot ring", ro.BundleVersion)
	}
	a, err := s.changes.Request(r.Context(), p, store.ChangeActionBundlePublish, widenParams{
		RolloutID: ro.ID.String(), BundleVersion: ro.BundleVersion,
	}, reason)
	if err != nil {
		s.changeError(w, r, err)
		return true
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
		"message": "Widening past the pilot ring needs a second person to approve it.",
	})
	return true
}

// resumeParams is a request to resume a policy rollout paused on the pilot
// ring, when the workspace approves widening past the pilot ring: resuming
// is gated where promoting is (gateResume).
type resumeParams struct {
	ResumeRolloutID string `json:"resume_rollout_id"`
	BundleVersion   int64  `json:"bundle_version"`
	Reason          string `json:"reason"`
}

// gateResume is called by the resume handler: a paused rollout is resumed
// under the same second-person gate as a promote (gateWiden) -- on the
// pilot ring, in a workspace that approves widening only, it is stored as a
// bundle.publish request instead (202). A pause is never gated. It returns
// true when it has answered.
func (s *Server) gateResume(w http.ResponseWriter, r *http.Request, p tenancy.Principal, ro store.Rollout, reason string) bool {
	if replaying(r.Context()) || ro.Ring != store.RingInternal {
		return false
	}
	gated, err := s.publishBeyondPilot(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !gated {
		return false
	}
	why := reason
	if len(why) < changeapproval.MinReasonLen {
		why = fmt.Sprintf("Resume policy bundle v%d's rollout at the pilot ring: %s", ro.BundleVersion, reason)
	}
	a, err := s.changes.Request(r.Context(), p, store.ChangeActionBundlePublish, resumeParams{
		ResumeRolloutID: ro.ID.String(), BundleVersion: ro.BundleVersion, Reason: reason,
	}, why)
	if err != nil {
		s.changeError(w, r, err)
		return true
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
		"message": "Resuming this rollout needs a second person to approve it, as widening past the pilot ring does.",
	})
	return true
}

// registerWidenExecutor wraps the bundle.publish executor so a widen request
// is told apart from a publish by its params and replayed through the
// promote handler as the approver.
func (s *Server) registerWidenExecutor() {
	inner, ok := s.changes.Executor(store.ChangeActionBundlePublish)
	if !ok {
		return
	}
	isWiden := func(raw json.RawMessage) (widenParams, bool) {
		var wp widenParams
		if json.Unmarshal(raw, &wp) != nil || wp.RolloutID == "" {
			return wp, false
		}
		return wp, true
	}
	isResume := func(raw json.RawMessage) (resumeParams, bool) {
		var rp resumeParams
		if json.Unmarshal(raw, &rp) != nil || rp.ResumeRolloutID == "" {
			return rp, false
		}
		return rp, true
	}
	s.changes.Register(store.ChangeActionBundlePublish, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			if _, ok := isWiden(raw); ok {
				return nil
			}
			if _, ok := isResume(raw); ok {
				return nil
			}
			return inner.Validate(raw)
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			if _, ok := isWiden(a.Params); ok {
				return nil
			}
			if _, ok := isResume(a.Params); ok {
				return nil
			}
			if inner.Apply == nil {
				return nil
			}
			return inner.Apply(ctx, tx, approver, a)
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			if rp, ok := isResume(a.Params); ok {
				// Replayed through the resume handler as the approver, with
				// the requester's reason, so the history and audit rows say
				// why it was resumed.
				body, err := json.Marshal(map[string]string{"reason": rp.Reason})
				if err != nil {
					return err
				}
				ctx = context.WithValue(tenancy.WithPrincipal(ctx, approver), replayKey{}, true)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost,
					"/api/v1/rollouts/"+rp.ResumeRolloutID+"/resume", bytes.NewReader(body))
				if err != nil {
					return err
				}
				req.Header.Set("Content-Type", "application/json")
				req.ContentLength = int64(len(body))
				req.SetPathValue("id", rp.ResumeRolloutID)
				rec := &captureWriter{header: http.Header{}, code: http.StatusOK}
				s.handleResumeRollout(rec, req)
				if rec.code >= 400 {
					return errors.New(rec.message())
				}
				return nil
			}
			wp, ok := isWiden(a.Params)
			if !ok {
				if inner.AfterCommit == nil {
					return nil
				}
				return inner.AfterCommit(ctx, approver, a)
			}
			path, handler := "/api/v1/rollouts/"+wp.RolloutID+"/promote", s.handlePromoteRollout
			ctx = context.WithValue(tenancy.WithPrincipal(ctx, approver), replayKey{}, true)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, nil)
			if err != nil {
				return err
			}
			req.SetPathValue("id", wp.RolloutID)
			rec := &captureWriter{header: http.Header{}, code: http.StatusOK}
			handler(rec, req)
			if rec.code >= 400 {
				return errors.New(rec.message())
			}
			// Widened by a second person: from here it walks the rings the
			// way its speed does on its own.
			return s.db.ResumeRolloutAutoPromote(ctx, a.TenantID, wp.RolloutID)
		},
	})
}

// roleTitle is a role as a sentence names it.
func roleTitle(role string) string {
	switch role {
	case "owner":
		return "an Owner"
	case "admin":
		return "an Admin"
	}
	return role
}
