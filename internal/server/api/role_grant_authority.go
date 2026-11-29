package api

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Whose authority an approved Owner/Admin grant applies with (Govern/Admin
// live test N6).
//
// A grant used to replay as the approver, so only an Owner could apply an
// Owner grant -- while the queue said "a second Owner or Admin" could approve
// it, offered Approve to Admins (and to the person being promoted), and a
// single-owner workspace could never add a second Owner. Now:
//
//   - a grant someone asked for in the console (or with a token, or by saving
//     the sign-in configuration) applies with the REQUESTER's authority,
//     checked again at apply time: they must still be an Owner or Admin, and
//     an Owner to make an Owner. The approver is the second person: a
//     different human who holds approval.configure (an Owner or Admin) and
//     passes step-up. So an Admin can approve the single Owner's request to
//     add a second Owner;
//   - an elevation a sign-in or SCIM push held is filed in the elevated
//     person's own name, and they hold no authority to grant it, so it
//     applies with the approver's: an Owner grant needs an Owner approver;
//   - the person a grant would elevate never approves it.
//
// roleGrantBlocker says why p may not approve a, or "" when nothing here
// stands in the way; it is what the approve handler enforces and what the
// queue's may_approve reports, so the console offers Approve only to those
// who can.

// roleGrantView is what of a role.grant_admin request the checks read.
type roleGrantView struct {
	rp            replayParams
	target        uuid.UUID // the person it would elevate, for user.role
	approverAuth  bool      // applies with the approver's authority
	requesterRole string    // the requester's role now (requester authority)
	requesterOK   bool      // the requester is still an active member
}

func (s *Server) roleGrantViewOf(ctx context.Context, tenantID uuid.UUID, a store.ChangeApproval) (roleGrantView, error) {
	var v roleGrantView
	if err := json.Unmarshal(a.Params, &v.rp); err != nil {
		return v, err
	}
	switch v.rp.Route {
	case "user.role", "rbac.user_roles":
		v.target, _ = uuid.Parse(v.rp.PathValues["id"])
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
	if v.target != uuid.Nil && v.target == p.UserID {
		return "it would make you an Owner or Admin; someone else has to approve it"
	}
	wantsOwner := v.rp.Role == "owner"
	if v.approverAuth {
		if wantsOwner && p.Role != "owner" {
			return "only an Owner can approve making someone an Owner from a sign-in"
		}
		return ""
	}
	if !v.requesterOK || !adminRole(v.requesterRole) || (wantsOwner && v.requesterRole != "owner") {
		return "the person who asked no longer holds the role needed to make this change; ask them, or someone who does, to propose it again"
	}
	return ""
}

// replayAuthority is the principal an approved change replays as: for an
// Owner/Admin grant, the requester's current self unless it applies with the
// approver's authority (above); for anything else, the approver.
func (s *Server) replayAuthority(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) (tenancy.Principal, error) {
	if a.Action != store.ChangeActionRoleGrantAdmin {
		return approver, nil
	}
	v, err := s.roleGrantViewOf(ctx, approver.TenantID, a)
	if err != nil {
		return tenancy.Principal{}, err
	}
	if v.approverAuth {
		return approver, nil
	}
	email, role, active, ok, err := s.db.UserAuthority(ctx, approver.TenantID, a.RequestedBy)
	if err != nil {
		return tenancy.Principal{}, err
	}
	if !ok || !active {
		return tenancy.Principal{}, errors.New("the person who asked is no longer an active member")
	}
	return tenancy.Principal{UserID: a.RequestedBy, TenantID: approver.TenantID, Email: email, Role: role}, nil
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
// make themselves, and the Owner/Admin grant rules. The approve handler
// enforces each of these again on its own.
func (s *Server) approveBlocker(ctx context.Context, p tenancy.Principal, a store.ChangeApproval, set rbac.Set) string {
	switch {
	case p.ServiceAccountTokenID != uuid.Nil:
		return "a change is approved by a person signed in to the console"
	case a.RequestedBy == p.UserID || (a.RequestedByHuman != nil && *a.RequestedByHuman == p.UserID):
		return "it is your own request"
	case !set.Has(rbac.ApprovalDecide):
		return "you do not decide change requests"
	}
	if perm, gated := gatedPermission(a.Action); gated && !set.Has(perm) {
		return "approving it needs the permission to make it (" + string(perm) + ")"
	}
	if a.Action == store.ChangeActionRoleGrantAdmin {
		v, err := s.roleGrantViewOf(ctx, p.TenantID, a)
		if err != nil {
			return "it could not be read"
		}
		return s.roleGrantBlocker(p, a, v)
	}
	return ""
}
