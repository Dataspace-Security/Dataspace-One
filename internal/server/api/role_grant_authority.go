package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Whose authority an approved Owner/Admin grant applies with (Govern/Admin
// live test N6), and who may be its second person (round-4 decision,
// 2026-11-29).
//
// The second person on an Owner/Admin grant is ANY other active human
// member of the workspace who signs in to the console -- Owner, Admin,
// Analyst or Auditor alike. Never:
//
//   - the requester, nor the person behind a token that filed it;
//   - a person the grant would elevate (the member being promoted, the
//     holders of a custom role being widened, the members of a SCIM group
//     being mapped to Admin);
//   - a service account or an API-key token.
//
// Approving still asks the approver for step-up (approvalStepUp). The gate
// is on by default (store.DefaultChangeMode), and because anyone else can
// approve, a new single-owner workspace adds its first admin by inviting
// anyone first and having them approve.
//
// Whose authority it applies with:
//
//   - a grant someone asked for in the console (or with a token, or by saving
//     the sign-in configuration) applies with the REQUESTER's authority,
//     checked again at apply time: they must still be an Owner or Admin, and
//     an Owner to make an Owner;
//   - an elevation a sign-in or SCIM push held is filed in the elevated
//     person's own name. Its authority is the identity-provider mapping an
//     administrator configured (only an Owner can map to Owner), so it
//     applies as the approver acting for that mapping, at the role the
//     mapping asked for, and the audit row says so.
//
// roleGrantBlocker says why p may not approve a, or "" when nothing here
// stands in the way; it is what the approve handler enforces and what the
// queue's may_approve reports, so the console offers Approve only to those
// who can.

// roleGrantView is what of a role.grant_admin request the checks read.
type roleGrantView struct {
	rp            replayParams
	target        uuid.UUID   // the person it would elevate, for user.role
	elevates      []uuid.UUID // everyone it would elevate, target included
	approverAuth  bool        // held from a sign-in or SCIM push
	requesterRole string      // the requester's role now (requester authority)
	requesterOK   bool        // the requester is still an active member
}

func (s *Server) roleGrantViewOf(ctx context.Context, tenantID uuid.UUID, a store.ChangeApproval) (roleGrantView, error) {
	var v roleGrantView
	if err := json.Unmarshal(a.Params, &v.rp); err != nil {
		return v, err
	}
	switch v.rp.Route {
	case "user.role", "rbac.user_roles":
		v.target, _ = uuid.Parse(v.rp.PathValues["id"])
		if v.target != uuid.Nil {
			v.elevates = []uuid.UUID{v.target}
		}
	case "rbac.role_update":
		ids, err := s.db.RBACRoleHolderIDs(ctx, tenantID, v.rp.PathValues["name"])
		if err != nil {
			return v, err
		}
		v.elevates = ids
	case "scim.group_role":
		if gid, err := uuid.Parse(v.rp.PathValues["id"]); err == nil {
			ids, err := s.db.SCIMGroupMemberIDs(ctx, tenantID, gid)
			if err != nil {
				return v, err
			}
			v.elevates = ids
		}
	}
	// Held from a sign-in or SCIM push: filed in the elevated person's name.
	v.approverAuth = v.rp.Route == "user.role" && v.target != uuid.Nil && v.target == a.RequestedBy
	if !v.approverAuth {
		_, role, active, ok, err := s.db.UserAuthority(ctx, tenantID, a.RequestedBy)
		if err != nil {
			return v, err
		}
		v.requesterRole, v.requesterOK = role, ok && active
	}
	return v, nil
}

// roleGrantBlocker: see the block comment above.
func (s *Server) roleGrantBlocker(p tenancy.Principal, a store.ChangeApproval, v roleGrantView) string {
	if slices.Contains(v.elevates, p.UserID) {
		return "it would make you an Owner or Admin; someone else has to approve it"
	}
	if v.approverAuth {
		return ""
	}
	wantsOwner := v.rp.Role == "owner"
	if !v.requesterOK || !adminRole(v.requesterRole) || (wantsOwner && v.requesterRole != "owner") {
		return "the person who asked no longer holds the role needed to make this change; ask them, or someone who does, to propose it again"
	}
	return ""
}

// grantAdminDeciderBlocker says why p cannot be the second person on an
// Owner/Admin grant at all, or "": a token, a service account, and anyone
// who is not an active member signing in to the console.
func (s *Server) grantAdminDeciderBlocker(ctx context.Context, p tenancy.Principal) (string, error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		return "a change is approved by a person signed in to the console", nil
	}
	role, active, machine, ok, err := s.db.MemberStanding(ctx, p.TenantID, p.UserID)
	if err != nil {
		return "", err
	}
	switch {
	case machine:
		return "a change is approved by a person signed in to the console, not a service account", nil
	case !ok || !active:
		return "only an active member of this workspace can approve it", nil
	case !slices.Contains(store.ConsoleRoles, role):
		return "only a member who signs in to the console can approve it", nil
	}
	return "", nil
}

// grantAdminApprovers lists who may approve a: every other active human
// console member, less the requester, the person behind its token and the
// people it would elevate. roles narrows it (empty: every console role).
func (s *Server) grantAdminApprovers(ctx context.Context, tenantID uuid.UUID, a store.ChangeApproval, roles []string) ([]uuid.UUID, error) {
	except := []uuid.UUID{a.RequestedBy}
	if a.RequestedByHuman != nil {
		except = append(except, *a.RequestedByHuman)
	}
	if v, err := s.roleGrantViewOf(ctx, tenantID, a); err == nil {
		except = append(except, v.elevates...)
	} else {
		return nil, err
	}
	return s.db.GrantAdminApprovers(ctx, tenantID, except, roles)
}

// replayAuthority is the principal an approved change replays as, and the
// name the audit row gives that authority: for an Owner/Admin grant, the
// requester's current self, or -- held from a sign-in or SCIM push -- the
// approver acting for the identity-provider mapping (above); for anything
// else, the approver.
func (s *Server) replayAuthority(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) (tenancy.Principal, string, error) {
	if a.Action != store.ChangeActionRoleGrantAdmin {
		return approver, approver.Email, nil
	}
	v, err := s.roleGrantViewOf(ctx, approver.TenantID, a)
	if err != nil {
		return tenancy.Principal{}, "", err
	}
	if v.approverAuth {
		if !adminRole(v.rp.Role) {
			// A request stored before the role was recorded: as the approver.
			return approver, approver.Email, nil
		}
		// The mapping's authority, exercised by the approver for this one
		// replayed role change: the approver's identity (so the row names
		// them), the role the mapping asked for (so the change can be made
		// whatever the approver's own role).
		as := tenancy.Principal{UserID: approver.UserID, TenantID: approver.TenantID, Email: approver.Email, Role: v.rp.Role}
		return as, "the " + viaTitle(v.rp.Via) + " role mapping", nil
	}
	email, role, active, ok, err := s.db.UserAuthority(ctx, approver.TenantID, a.RequestedBy)
	if err != nil {
		return tenancy.Principal{}, "", err
	}
	if !ok || !active {
		return tenancy.Principal{}, "", errors.New("the person who asked is no longer an active member")
	}
	return tenancy.Principal{UserID: a.RequestedBy, TenantID: approver.TenantID, Email: email, Role: role}, email, nil
}

// changeApprovalView is a change request as the queue serves it, with
// whether the caller may approve it and, if not, why.
type changeApprovalView struct {
	store.ChangeApproval
	MayApprove    bool   `json:"may_approve"`
	WhyNotApprove string `json:"why_not_approve,omitempty"`
	// AppliesWith says whose authority a pending change applies with once
	// approved: "requester" for an Owner/Admin grant asked for in the
	// console, "approver" for anything else (replayAuthority).
	AppliesWith string `json:"applies_with,omitempty"`
}

// appliesWith is replayAuthority's answer without the lookup: "requester"
// or "approver".
func appliesWith(a store.ChangeApproval) string {
	if a.Action != store.ChangeActionRoleGrantAdmin {
		return "approver"
	}
	var rp replayParams
	if err := json.Unmarshal(a.Params, &rp); err != nil {
		return "approver"
	}
	if rp.Route == "user.role" {
		if t, err := uuid.Parse(rp.PathValues["id"]); err == nil && t == a.RequestedBy {
			return "approver"
		}
	}
	return "requester"
}

// approveBlocker says why p may not approve a, or "": a token, their own
// request (or one filed with a token they minted), a change they could not
// make themselves, and the Owner/Admin grant rules (any other active human
// member may approve those). The approve handler enforces each of these
// again on its own.
func (s *Server) approveBlocker(ctx context.Context, p tenancy.Principal, a store.ChangeApproval, set rbac.Set) string {
	switch {
	case p.ServiceAccountTokenID != uuid.Nil:
		return "a change is approved by a person signed in to the console"
	case a.RequestedBy == p.UserID || (a.RequestedByHuman != nil && *a.RequestedByHuman == p.UserID):
		return "it is your own request"
	}
	if a.Action == store.ChangeActionRoleGrantAdmin {
		why, err := s.grantAdminDeciderBlocker(ctx, p)
		if err != nil {
			return "it could not be read"
		}
		if why != "" {
			return why
		}
		v, err := s.roleGrantViewOf(ctx, p.TenantID, a)
		if err != nil {
			return "it could not be read"
		}
		return s.roleGrantBlocker(p, a, v)
	}
	if !set.Has(rbac.ApprovalDecide) {
		return "you do not decide change requests"
	}
	if perm, gated := gatedPermission(a.Action); gated && !set.Has(perm) {
		return "approving it needs the permission to make it (" + string(perm) + ")"
	}
	return ""
}
