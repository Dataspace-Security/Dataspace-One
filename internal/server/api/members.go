package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Member management: the write side of GET /api/v1/users, which was
// read-only for as long as it existed because nothing behind it could change
// a role or end an account. Four rules recur across these handlers and are
// stated once here:
//
//   - Only an owner grants or removes the owner role. An admin who could do
//     either could make themselves owner, and the role would mean nothing.
//   - Nobody acts on their own account here. Changing your own role,
//     suspending or removing yourself are each either pointless or a way to
//     lock the last administrator out; sign-out has its own endpoint.
//   - The last owner stays. A workspace with no owner has nobody who can
//     ever again do the things only an owner can.
//   - Service accounts are not members. They have their own page and their
//     own disable (service_accounts.go); GetMember does not resolve them.

// targetMember resolves the {id} in the path to a current human member,
// writing the response itself when it cannot: 400 for a malformed id, 404
// for anything that is not a current member of this tenant.
func (s *Server) targetMember(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.Member, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return store.Member{}, false
	}
	m, err := s.db.GetMember(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return store.Member{}, false
		}
		s.fail(w, r, err)
		return store.Member{}, false
	}
	return m, true
}

// lastOwner reports whether m is the only owner who can still sign in, and
// writes the refusal if so. Checked before any change that would take an
// owner out of circulation: demotion, suspension, removal.
func (s *Server) lastOwner(w http.ResponseWriter, r *http.Request, p tenancy.Principal, m store.Member) bool {
	if m.Role != "owner" || m.Disabled {
		return false
	}
	n, err := s.db.CountOwners(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if n <= 1 {
		writeError(w, r, http.StatusConflict, "cannot remove the last owner")
		return true
	}
	return false
}

type changeRoleRequest struct {
	Role string `json:"role"`
}

// handleChangeRole sets a member's role. Takes effect on their next request
// -- LookupSession reads users.role every time rather than caching it.
//
// PATCH /api/v1/users/{id}  {"role": "admin"}
func (s *Server) handleChangeRole(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req changeRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !validMemberRole(req.Role) {
		writeError(w, r, http.StatusBadRequest, "unknown role")
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	if m.ID == p.UserID {
		writeError(w, r, http.StatusBadRequest, "you cannot change your own role")
		return
	}
	if (req.Role == "owner" || m.Role == "owner") && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can grant or remove the owner role")
		return
	}
	if req.Role == m.Role {
		writeJSON(w, r, http.StatusOK, map[string]any{"role": m.Role, "changed": false})
		return
	}
	if req.Role != "owner" && s.lastOwner(w, r, p, m) {
		return
	}
	// gaps-p8 (GC6): making someone an Owner or Admin may need a second person.
	if req.Role == "owner" || req.Role == "admin" {
		body, _ := json.Marshal(req)
		if s.p8GateReplayParams(w, r, p, store.ChangeActionRoleGrantAdmin, replayParams{
			Route: "user.role", PathValues: map[string]string{"id": m.ID.String()},
			Summary: "make " + m.Email + " " + roleTitle(req.Role), Role: req.Role,
		}, body) {
			return
		}
	}

	if err := s.db.SetUserRole(r.Context(), p.TenantID, m.ID, req.Role); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.role_change", "user", m.ID.String(), map[string]any{
		"email": m.Email, "old": m.Role, "new": req.Role,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"role": req.Role, "changed": true})
}

type evidenceAccessRequest struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// handleSetEvidenceAccess grants or withdraws a member's right to read
// evidence. This is the one grant in the product that is not a role: triaging
// an incident and reading masked fragments of the data behind it are different
// things, and until now nothing in the console or the API could change it, so
// only the owner who signed the workspace up ever held it.
//
// Administrators only, never on yourself (an admin who could grant themselves
// evidence access would make the separation meaningless), a reason is required,
// and every change is audited with it. Only an owner changes an owner's.
//
// PUT /api/v1/users/{id}/evidence-access  {"allowed": true, "reason": "..."}
func (s *Server) handleSetEvidenceAccess(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req evidenceAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeError(w, r, http.StatusBadRequest, "a reason is required")
		return
	}
	if len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "the reason must be 500 characters or fewer")
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	if m.ID == p.UserID {
		writeError(w, r, http.StatusBadRequest, "you cannot change your own evidence access")
		return
	}
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can change an owner's evidence access")
		return
	}
	if m.MayViewEvidence == req.Allowed {
		writeJSON(w, r, http.StatusOK, map[string]any{"may_view_evidence": m.MayViewEvidence, "changed": false})
		return
	}
	if err := s.db.SetMayViewEvidence(r.Context(), p.TenantID, m.ID, req.Allowed); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.evidence_access", "user", m.ID.String(), map[string]any{
		"email": m.Email, "allowed": req.Allowed, "reason": reason,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"may_view_evidence": req.Allowed, "changed": true})
}

type reasonRequest struct {
	Reason string `json:"reason"`
}

// requiredReason decodes a body whose only field is a reason, and refuses
// an empty one: the reason is what the audit log will show the next person
// who asks why this account stopped working.
func requiredReason(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req reasonRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return "", false
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeError(w, r, http.StatusBadRequest, "a reason is required")
		return "", false
	}
	return reason, true
}

// handleSuspendUser disables a member and ends their sessions now. Reversed
// by handleReinstateUser; the account, its role and its evidence grant are
// untouched meanwhile.
//
// POST /api/v1/users/{id}/suspend  {"reason": "..."}
func (s *Server) handleSuspendUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	reason, ok := requiredReason(w, r)
	if !ok {
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	if m.ID == p.UserID {
		writeError(w, r, http.StatusBadRequest, "you cannot suspend yourself")
		return
	}
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can suspend an owner")
		return
	}
	if m.Disabled {
		writeJSON(w, r, http.StatusOK, map[string]any{"suspended": true, "changed": false})
		return
	}
	if s.lastOwner(w, r, p, m) {
		return
	}

	now := time.Now()
	if err := s.db.SetUserDisabled(r.Context(), p.TenantID, m.ID, true); err != nil {
		s.fail(w, r, err)
		return
	}
	ended, err := s.db.RevokeUserSessions(r.Context(), p.TenantID, m.ID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.suspend", "user", m.ID.String(), map[string]any{
		"email": m.Email, "reason": reason, "sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"suspended": true, "changed": true, "sessions_ended": ended})
}

// handleReinstateUser lifts a suspension.
//
// POST /api/v1/users/{id}/reinstate
func (s *Server) handleReinstateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can reinstate an owner")
		return
	}
	if !m.Disabled {
		writeJSON(w, r, http.StatusOK, map[string]any{"suspended": false, "changed": false})
		return
	}
	if err := s.db.SetUserDisabled(r.Context(), p.TenantID, m.ID, false); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.reinstate", "user", m.ID.String(), map[string]any{"email": m.Email})
	writeJSON(w, r, http.StatusOK, map[string]any{"suspended": false, "changed": true})
}

// handleRemoveUser takes a member out of the workspace for good. The row
// stays so the audit log keeps its actor -- see 0047_invitations.sql -- and
// the account can come back only by being invited again, which reinstates
// that same row (AcceptInvitation).
//
// DELETE /api/v1/users/{id}  {"reason": "..."}
func (s *Server) handleRemoveUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	reason, ok := requiredReason(w, r)
	if !ok {
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	if m.ID == p.UserID {
		writeError(w, r, http.StatusBadRequest, "you cannot remove yourself")
		return
	}
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can remove an owner")
		return
	}
	if s.lastOwner(w, r, p, m) {
		return
	}

	now := time.Now()
	if err := s.db.RemoveUser(r.Context(), p.TenantID, m.ID, now); err != nil {
		s.fail(w, r, err)
		return
	}
	ended, err := s.db.RevokeUserSessions(r.Context(), p.TenantID, m.ID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.remove", "user", m.ID.String(), map[string]any{
		"email": m.Email, "role": m.Role, "reason": reason, "sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"removed": true, "sessions_ended": ended})
}

// handleRevokeUserSessions ends every session a member holds, without
// changing the account: the "I think their laptop was stolen" action, where
// they sign back in and carry on.
//
// POST /api/v1/users/{id}/sessions/revoke
func (s *Server) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	// The same rule as suspend, remove and change-role: an admin does not
	// act on an owner. Ending the owner's sessions is milder than those,
	// but it is still an admin pushing the person above them out of the
	// console, and the owner can do it to themselves.
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can end an owner's sessions")
		return
	}
	ended, err := s.db.RevokeUserSessions(r.Context(), p.TenantID, m.ID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.sessions_revoke", "user", m.ID.String(), map[string]any{
		"email": m.Email, "sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true, "sessions_ended": ended})
}
