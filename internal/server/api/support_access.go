package api

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Vendor support access: the workspace owner's grant that lets a platform
// operator enter the workspace as "Dataspace support" (0127). Off unless
// granted; a grant is time-boxed to one of supportGrantDurations and can be
// revoked at any time, which also ends every live support session. Reading
// it is open to every role, like the legal hold: who may let the vendor in,
// and whether it is in now, is an auditor's question. Changing it is the
// owner's, behind step-up.

// supportGrantDurations are the grant lengths the console offers. A fixed
// set rather than any duration, so "for how long" reads the same in the
// audit log as on the card.
var supportGrantDurations = map[string]time.Duration{
	"1h": time.Hour,
	"1d": 24 * time.Hour,
	"3d": 72 * time.Hour,
}

const (
	supportGrantReasonMin = 10
	supportGrantReasonMax = 500
)

// supportAccessView is the GET and write responses' body.
func supportAccessView(a store.SupportAccess, now time.Time) map[string]any {
	return map[string]any{
		"support_access": a,
		"active":         a.ActiveAt(now),
		"durations":      []string{"1h", "1d", "3d"},
	}
}

// handleGetSupportAccess: GET /api/v1/support-access.
func (s *Server) handleGetSupportAccess(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	a, err := s.db.GetSupportAccess(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, supportAccessView(a, time.Now()))
}

// handleGrantSupportAccess: PUT /api/v1/support-access {duration, reason}.
// Owner only and stepped up. Replaces any live grant.
func (s *Server) handleGrantSupportAccess(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var req struct {
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	d, known := supportGrantDurations[req.Duration]
	if !known {
		writeError(w, r, http.StatusBadRequest, "duration must be one of 1h, 1d or 3d")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(reason); n < supportGrantReasonMin || n > supportGrantReasonMax {
		writeError(w, r, http.StatusBadRequest, "a reason of 10 to 500 characters is required")
		return
	}
	if !s.requireStepUp(w, r, p, "support_access.grant") {
		return
	}
	now := time.Now()
	a, err := s.db.GrantSupportAccess(r.Context(), p.TenantID, p.UserID, d, reason, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "support_access.grant", "tenant", p.TenantID.String(), map[string]any{
		"duration": req.Duration, "reason": reason, "expires_at": a.ExpiresAt,
	})
	writeJSON(w, r, http.StatusOK, supportAccessView(a, now))
}

// handleRevokeSupportAccess: DELETE /api/v1/support-access. Owner only and
// stepped up. Ends the grant and every live support session now.
func (s *Server) handleRevokeSupportAccess(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	if !s.requireStepUp(w, r, p, "support_access.revoke") {
		return
	}
	now := time.Now()
	a, revoked, ended, err := s.db.RevokeSupportAccess(r.Context(), p.TenantID, p.UserID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "support_access.revoke", "tenant", p.TenantID.String(), map[string]any{
		"revoked": revoked, "sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, supportAccessView(a, now))
}

// handleDismissSupportAccessNotice: POST /api/v1/support-access/notice/dismiss.
// Owner only: the notice is shown to owners, and dismissing it changes
// nothing about who can enter.
func (s *Server) handleDismissSupportAccessNotice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	if err := s.db.DismissSupportAccessNotice(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.db.GetSupportAccess(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, supportAccessView(a, time.Now()))
}

// noSupportGrantMsg is what handlePlatformEnterTenant answers an operator
// when the workspace has no live grant; the operator console shows it as is.
const noSupportGrantMsg = "This workspace hasn't granted support access."
