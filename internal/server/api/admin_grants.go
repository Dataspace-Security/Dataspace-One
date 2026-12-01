package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// M1 (user decision, 2026-11-28): nobody becomes an Owner or Admin without a
// second person's approval, on any path, when the workspace's
// role.grant_admin setting is two_person -- the one switch GC6 already uses
// for the Members page and invitations.
//
// Two kinds of path, two treatments:
//
//   - Configuration that would make admins: the OIDC default role, a SAML
//     default role or group mapping, a SCIM group's role mapping, and an
//     Admin- or Owner-level service account or API key. The admin-granting
//     part is held as a change approval and replayed when a second person
//     approves; everything else in the same save applies at once (an SSO
//     save also rotates the owner's recovery code, which must reach the
//     owner who made it, so the save itself is never held). Lowering or
//     removing such configuration is never held.
//
//   - A person an SSO sign-in (OIDC, SAML) or a SCIM push would make an
//     Owner or Admin, who is not one already: they get Analyst -- the
//     highest role below Admin -- and a request "make <person> an Admin
//     (from SAML)" is filed for them, once however often they sign in or
//     the identity provider pushes. Approving it replays the ordinary role
//     change as the approver. The request is filed in the person's own
//     name, so they can never be the one who approves it.
//
// Nothing here ever lowers anyone: an existing Owner or Admin keeps their
// role whatever their identity provider says, and a demotion is never held.
// With the setting off every path behaves as before, and each grant is
// still written to the audit log.

// adminRole reports whether a role is Owner or Admin.
func adminRole(role string) bool { return role == "owner" || role == "admin" }

// roleRank orders roles by how much they can do.
func roleRank(role string) int {
	switch role {
	case "owner":
		return 5
	case "admin":
		return 4
	case "analyst":
		return 3
	case "auditor":
		return 2
	case roleEmployee:
		return 1
	}
	return 0
}

// heldRole is what a person is given while their Owner or Admin grant
// waits: Analyst, the highest built-in role below Admin, which every
// Owner or Admin mapping already includes.
const heldRole = "analyst"

// viaTitle names where a grant came from, as a sentence says it.
func viaTitle(via string) string {
	switch via {
	case "oidc":
		return "SSO"
	case "saml":
		return "SAML"
	case "scim":
		return "SCIM"
	}
	return via
}

// askedForBy is who a held grant's "Asked for by" fact names. An SSO or
// SAML mapping held from a save in Settings was asked for by the person who
// saved it, not by the identity provider (D6); an elevation a sign-in or a
// SCIM push filed names where it came from.
func askedForBy(p tenancy.Principal, rp replayParams) string {
	switch rp.Route {
	case "oidc.default_role", "saml.roles":
		if p.Email != "" {
			return p.Email + ", saving the " + viaTitle(rp.Via) + " settings"
		}
	}
	if rp.Via != "" {
		return viaTitle(rp.Via)
	}
	return ""
}

// adminGrantHeld reports whether making someone an Owner or Admin needs a
// second person in this workspace.
func (s *Server) adminGrantHeld(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	if s.changes == nil {
		return false, nil
	}
	mode, err := s.changes.Mode(ctx, tenantID, store.ChangeActionRoleGrantAdmin)
	if err != nil {
		return false, err
	}
	return mode == store.ChangeModeTwoPerson, nil
}

// requestPlainReplay files a role.grant_admin request that replays rp (with
// an unsealed body in rp.Plain) once approved, unless the same change is
// already waiting, in which case that request's id comes back with
// deduplicated set.
func (s *Server) requestPlainReplay(ctx context.Context, p tenancy.Principal, rp replayParams, reason string) (uuid.UUID, bool, error) {
	if id, ok, err := s.db.PendingReplay(ctx, p.TenantID, store.ChangeActionRoleGrantAdmin, rp.Route, rp.PathValues, rp.Plain); err != nil {
		return uuid.Nil, false, err
	} else if ok {
		return id, true, nil
	}
	if len(strings.TrimSpace(reason)) < changeapproval.MinReasonLen {
		reason = "Proposed: " + rp.Summary
	}
	if rp.Facts == nil {
		rp.Facts = s.replayFacts(ctx, p.TenantID, rp.Route, rp.PathValues, rp.Plain)
		if by := askedForBy(p, rp); by != "" {
			rp.Facts = append(rp.Facts, replayFact{Label: "Asked for by", Value: by})
		}
	}
	a, err := s.changes.Request(ctx, p, store.ChangeActionRoleGrantAdmin, rp, reason)
	if err != nil {
		return uuid.Nil, false, err
	}
	return a.ID, false, nil
}

// changeReason is the reason the caller typed for a held change, else one
// written from the summary.
func changeReason(r *http.Request, summary string) string {
	reason := strings.TrimSpace(r.Header.Get("X-Change-Reason"))
	if len(reason) < changeapproval.MinReasonLen {
		reason = "Proposed from the console: " + summary
	}
	return reason
}

// pendingApproval is the "waiting for a second person" part of a response
// whose other parts did apply.
func pendingApproval(id uuid.UUID, message string) map[string]any {
	return map[string]any{
		"approval_id": id, "status": store.ChangeStatusPending,
		"action": store.ChangeActionRoleGrantAdmin, "message": message,
	}
}

// elevationTarget is the person a held grant is for.
type elevationTarget struct {
	ID    uuid.UUID
	Email string
	Role  string // the role they hold now
}

// elevationRefusalCooldown is how long a refused Owner or Admin grant from
// a sign-in or SCIM push stays refused when the facts behind it have not
// changed (NEW-M1): the identity provider keeps pushing the same mapping,
// and a denial that is filed again on the next push means nothing.
const elevationRefusalCooldown = 7 * 24 * time.Hour

// holdElevation files "make <person> an Admin (from SAML)" for a person
// whose sign-in or SCIM push would have made them one, and audits that it
// was held. actor is who made the push (the SCIM key), or nil for a
// sign-in. A request for the same person and role already waiting is not
// filed again. Nor is one a second person refused within the cool-off for
// the same reasons (basis): denied, or -- for SCIM, which pushes on its own
// schedule -- left to expire. Then nothing is filed, nobody is notified and
// no row is written: the refusal already is the record. A sign-in after an
// expiry does file again (L-5): the person is asking, once per sign-in at
// most, and the pending check keeps it to one request.
func (s *Server) holdElevation(ctx context.Context, tenantID uuid.UUID, target elevationTarget, wanted, via, basis, note string, actor *tenancy.Principal) (uuid.UUID, error) {
	body, _ := json.Marshal(map[string]string{"role": wanted})
	pathValues := map[string]string{"id": target.ID.String()}
	if id, refused, err := s.db.RecentlyRefusedReplay(ctx, tenantID, store.ChangeActionRoleGrantAdmin, "user.role",
		pathValues, body, via, basis, time.Now().Add(-elevationRefusalCooldown), via == "scim"); err != nil {
		return uuid.Nil, err
	} else if refused {
		s.log.Debug("held elevation not filed again: a second person refused it recently",
			"tenant", tenantID, "user", target.ID, "via", via, "approval", id)
		return id, nil
	}
	summary := fmt.Sprintf("make %s %s (from %s)", target.Email, roleTitle(wanted), viaTitle(via))
	var how string
	switch via {
	case "scim":
		how = "the identity provider's SCIM push"
	default:
		how = "their " + viaTitle(via) + " sign-in"
	}
	if note != "" {
		how += " (" + note + ")"
	}
	reason := fmt.Sprintf("%s would make %s %s. They were given the %s role until another member of this workspace approves.",
		how, target.Email, roleTitle(wanted), roleTitleBare(target.Role))
	reason = strings.ToUpper(reason[:1]) + reason[1:]
	// In the person's own name: the requester can never approve, so the
	// person being elevated is the one person who cannot release it.
	requester := tenancy.Principal{UserID: target.ID, TenantID: tenantID, Email: target.Email, Role: target.Role}
	// And a push made with a token is its minter's too (NEW-H1): whoever
	// holds the SCIM key can push any account, so the person who minted it
	// is not the second person on what it pushes.
	if actor != nil && actor.ServiceAccountTokenID != uuid.Nil {
		requester.ServiceAccountTokenID, requester.TokenMintedBy = actor.ServiceAccountTokenID, actor.TokenMintedBy
	}
	id, dedup, err := s.requestPlainReplay(ctx, requester, replayParams{
		Route: "user.role", PathValues: pathValues,
		Plain: body, Summary: summary, Role: wanted, Via: via, Basis: basis,
	}, reason)
	if err != nil {
		return uuid.Nil, err
	}
	detail := map[string]any{
		"email": target.Email, "wanted_role": wanted, "granted_role": target.Role, "via": via,
		"approval_id": id.String(), "already_waiting": dedup,
	}
	if note != "" {
		detail["context"] = note
	}
	s.auditElevation(ctx, tenantID, actor, "user.elevation_held", target.ID, detail)
	return id, nil
}

// auditElevation writes one audit row about a grant to a person: by the
// SCIM key that pushed it, or by the platform for a sign-in.
func (s *Server) auditElevation(ctx context.Context, tenantID uuid.UUID, actor *tenancy.Principal, action string, userID uuid.UUID, detail map[string]any) {
	body, _ := json.Marshal(detail)
	e := store.AuditEntry{
		TenantID: tenantID, ActorEmail: "platform", Action: action,
		TargetType: "user", TargetID: userID.String(), Detail: body,
	}
	if actor != nil {
		uid := actor.UserID
		e.ActorID, e.ActorEmail = &uid, actor.Email
	}
	if _, err := s.db.AppendAudit(ctx, e); err != nil {
		s.log.Error("audit entry lost: the change was made but its audit row was not written",
			"action", action, "tenant", tenantID, "err", err)
	}
}

// ssoProvisionRole is the role a person created on first SSO sign-in is
// given, from the role their mapping asks for: that role, unless it is Owner
// or Admin and the workspace wants a second person for those.
func (s *Server) ssoProvisionRole(ctx context.Context, tenantID uuid.UUID, wanted string) (string, error) {
	if !adminRole(wanted) {
		return wanted, nil
	}
	held, err := s.adminGrantHeld(ctx, tenantID)
	if err != nil || !held {
		return wanted, err
	}
	return heldRole, nil
}

// afterSSOProvision records an account an SSO sign-in created and, when its
// role was held back, asks a second person for the rest. A failure to file
// the request leaves the person at the lower role, never the higher.
func (s *Server) afterSSOProvision(ctx context.Context, user store.User, wanted, via, note string) {
	if wanted == "" || wanted == user.Role {
		return
	}
	if _, err := s.holdElevation(ctx, user.TenantID, elevationTarget{ID: user.ID, Email: user.Email, Role: user.Role},
		wanted, via, "", note, nil); err != nil {
		s.log.Error("could not file the approval for an SSO account's role; it keeps the lower role",
			"tenant", user.TenantID, "email", user.Email, "via", via, "err", err)
	}
}

// refileHeldElevation asks again, on a later sign-in or a SCIM
// re-activation, for an Owner or Admin grant a sign-in or SCIM push once
// held for this person and that nobody granted (L-5): JIT runs only when the
// account is created, so a request that expired unanswered left the person
// at the lower role with nothing waiting. Only for someone a grant was held
// for this way before -- an account made on the Members page is never
// raised by its sign-in -- who is still below the role their mapping wants
// now. holdElevation keeps it to one waiting request and honours a recent
// denial.
func (s *Server) refileHeldElevation(ctx context.Context, user store.User, wanted, via, basis, note string, actor *tenancy.Principal) {
	if user.Disabled || !adminRole(wanted) || roleRank(user.Role) >= roleRank(wanted) {
		return
	}
	held, err := s.adminGrantHeld(ctx, user.TenantID)
	if err != nil || !held {
		return
	}
	status, _, ok, err := s.db.LastElevationRequest(ctx, user.TenantID, user.ID, via)
	if err != nil {
		s.log.Error("could not read a held elevation; the person keeps the lower role", "tenant", user.TenantID, "user", user.ID, "err", err)
		return
	}
	if !ok || status == store.ChangeStatusApproved || status == store.ChangeStatusApprovedApplyFail ||
		status == store.ChangeStatusCancelled {
		// Never held this way, or decided for good: an approved grant
		// later taken away is not asked for again by a sign-in.
		return
	}
	if _, err := s.holdElevation(ctx, user.TenantID, elevationTarget{ID: user.ID, Email: user.Email, Role: user.Role},
		wanted, via, basis, note, actor); err != nil {
		s.log.Error("could not file the approval for a held elevation; the person keeps the lower role",
			"tenant", user.TenantID, "user", user.ID, "via", via, "err", err)
	}
}

// roleTitleBare is a role's name on its own: "Analyst".
func roleTitleBare(role string) string {
	if role == "" {
		return ""
	}
	return strings.ToUpper(role[:1]) + role[1:]
}

/* --- Replayed configuration: reachable only through an approval ----------- */

// replayOnly refuses a request that is not an approved change being
// replayed: these routes are not mounted, and this keeps it that way even
// if one were.
func replayOnly(w http.ResponseWriter, r *http.Request) bool {
	if !replaying(r.Context()) {
		writeError(w, r, http.StatusNotFound, "not found")
		return false
	}
	return true
}

// handleApplyOIDCDefaultRole sets the OIDC default role a second person
// approved. It replays with the requester's authority (replayAuthority):
// only an owner's request can make Owner the default.
func (s *Server) handleApplyOIDCDefaultRole(w http.ResponseWriter, r *http.Request) {
	if !replayOnly(w, r) {
		return
	}
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		DefaultRole string `json:"default_role"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := validateOIDCConfigSettings(p.Role, oidcConfigRequest{DefaultRole: body.DefaultRole}); err != nil || body.DefaultRole == "" {
		writeError(w, r, http.StatusForbidden, "this default role cannot be approved by you")
		return
	}
	if err := s.db.SetOIDCDefaultRole(r.Context(), p.TenantID, body.DefaultRole); err != nil {
		if errors.Is(err, store.ErrNoOIDCConfig) {
			writeError(w, r, http.StatusConflict, "OIDC is no longer configured for this workspace")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "oidc.default_role", "tenant", p.TenantID.String(), map[string]any{
		"default_role": body.DefaultRole,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"default_role": body.DefaultRole})
}

type samlRolesBody struct {
	DefaultRole string            `json:"default_role,omitempty"`
	GroupRoles  map[string]string `json:"group_roles,omitempty"`
}

// handleApplySAMLRoles applies the SAML default role and group mappings a
// second person approved, on top of the configuration as it is now.
func (s *Server) handleApplySAMLRoles(w http.ResponseWriter, r *http.Request) {
	if !replayOnly(w, r) {
		return
	}
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var body samlRolesBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := validateSAMLRoles(p.Role, samlConfigRequest{DefaultRole: body.DefaultRole, GroupRoles: body.GroupRoles}); err != nil {
		writeError(w, r, http.StatusForbidden, err.Error())
		return
	}
	// The role mapping and its audit row commit in one transaction.
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetSAMLRolesTx(ctx, tx, p.TenantID, body.DefaultRole, body.GroupRoles); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "saml.roles", "tenant", p.TenantID.String(), map[string]any{
			"default_role": body.DefaultRole, "group_roles": body.GroupRoles,
		})
	})
	if errors.Is(err, store.ErrNoSAMLConfig) {
		writeError(w, r, http.StatusConflict, "SAML is no longer configured for this workspace")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"applied": true})
}

// handleApplySCIMGroupRole sets the SCIM group role mapping a second person
// approved. The group's members at that moment take the role -- that is
// what was approved -- and each one who became an Admin is audited.
func (s *Server) handleApplySCIMGroupRole(w http.ResponseWriter, r *http.Request) {
	if !replayOnly(w, r) {
		return
	}
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed group id")
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	role := strings.ToLower(strings.TrimSpace(body.Role))
	if !adminRole(role) || role == "owner" {
		writeError(w, r, http.StatusBadRequest, "only an Admin mapping is held for approval")
		return
	}
	hold := &store.AdminHold{}
	g, _, err := s.db.UpdateSCIMGroup(store.WithAdminHold(r.Context(), hold), p.TenantID, id,
		store.SCIMGroupChange{SetRole: true, Role: &role})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusConflict, "the group no longer exists")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "scim.group.role", "scim_group", g.ID.String(), map[string]any{
		"display_name": g.DisplayName, "role": role, "members_promoted": len(hold.Promoted),
	})
	s.auditPromoted(r.Context(), p.TenantID, &p, g.DisplayName, hold.Promoted)
	writeJSON(w, r, http.StatusOK, map[string]any{"applied": true})
}

// auditPromoted writes a row for each person a SCIM group made an Admin.
func (s *Server) auditPromoted(ctx context.Context, tenantID uuid.UUID, actor *tenancy.Principal, group string, ids []uuid.UUID) {
	for _, id := range ids {
		email := ""
		if m, err := s.db.GetMember(ctx, tenantID, id); err == nil {
			email = m.Email
		}
		s.auditElevation(ctx, tenantID, actor, "scim.user.role", id, map[string]any{
			"email": email, "to": "admin", "via": "scim", "group": group,
		})
	}
}

// afterGroupRecompute deals with what a SCIM group write did to roles: each
// person held back from Admin gets their request, each person made an
// Admin is audited.
//
// The basis of each request is the group and when the person joined it, so
// a push that changes nothing does not file a refused request again, and
// leaving and re-joining the group (a real change) does (NEW-M1).
func (s *Server) afterGroupRecompute(ctx context.Context, p tenancy.Principal, groupID uuid.UUID, group string, hold *store.AdminHold) {
	s.auditPromoted(ctx, p.TenantID, &p, group, hold.Promoted)
	for _, id := range hold.Held {
		m, err := s.db.GetMember(ctx, p.TenantID, id)
		if err != nil || m.Disabled {
			continue
		}
		joined, err := s.db.SCIMMemberAddedAt(ctx, p.TenantID, groupID, id)
		if err != nil {
			s.log.Error("could not read a SCIM membership; the member keeps the lower role", "tenant", p.TenantID, "user", id, "err", err)
			continue
		}
		basis := "scim-group:" + groupID.String()
		if !joined.IsZero() {
			basis += ":" + joined.UTC().Format(time.RFC3339Nano)
		}
		if _, err := s.holdElevation(ctx, p.TenantID, elevationTarget{ID: m.ID, Email: m.Email, Role: m.Role},
			"admin", "scim", basis, fmt.Sprintf("member of group %q", group), &p); err != nil {
			s.log.Error("could not file the approval for a SCIM group's Admin role; the member keeps the lower role",
				"tenant", p.TenantID, "user", id, "err", err)
		}
	}
}

// handleApplyAPIKeyAccount creates the Admin-level account behind an API
// key, which a second person approved. The key itself is minted by asking
// again: its token can only be shown to the person who asks for it.
func (s *Server) handleApplyAPIKeyAccount(w http.ResponseWriter, r *http.Request) {
	if !replayOnly(w, r) {
		return
	}
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := decodeJSON(w, r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if body.Role != "admin" {
		writeError(w, r, http.StatusBadRequest, "only an Admin-level key account is held for approval")
		return
	}
	// The service account and its audit row commit in one transaction.
	var account store.User
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		u, err := s.db.EnsureAPIKeyAccountTx(ctx, tx, p.TenantID, body.Name, apiKeyAccountEmail(body.Name), body.Role)
		if err != nil {
			return err
		}
		account = u
		return s.auditInTx(ctx, tx, p, "api_key.account_create", "user", account.ID.String(), map[string]any{
			"name": body.Name, "role": body.Role,
		})
	})
	if errors.Is(err, store.ErrAPIKeyAccountMismatch) {
		writeError(w, r, http.StatusConflict, "that name now belongs to a service account with a different access level")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"service_account_id": account.ID})
}

/* --- Members: what is waiting ---------------------------------------------- */

// pendingGrantsByUser maps each person to the newest Owner or Admin grant
// waiting for them. A failure to read is logged and shows nothing waiting:
// the list itself is what the page is for.
func (s *Server) pendingGrantsByUser(ctx context.Context, tenantID uuid.UUID) map[uuid.UUID]store.PendingRoleGrant {
	out := map[uuid.UUID]store.PendingRoleGrant{}
	grants, err := s.db.PendingRoleGrants(ctx, tenantID)
	if err != nil {
		s.log.Warn("members: could not read waiting role grants", "err", err)
		return out
	}
	for _, g := range grants {
		if _, seen := out[g.UserID]; !seen {
			out[g.UserID] = g
		}
	}
	return out
}

// pendingRole is a waiting Owner or Admin grant as a member row carries it.
type pendingRole struct {
	ApprovalID string    `json:"approval_id"`
	Role       string    `json:"role,omitempty"`
	Via        string    `json:"via,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
}
