package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// rolloutWindowResponse is the window plus what it means right now, so the
// console does not have to reimplement the weekly arithmetic to say "open"
// or "opens Monday 10:00".
type rolloutWindowResponse struct {
	store.RolloutWindow
	OpenNow bool       `json:"open_now"`
	Reason  string     `json:"reason,omitempty"`
	OpensAt *time.Time `json:"opens_at,omitempty"`
}

func windowResponse(w store.RolloutWindow, now time.Time) rolloutWindowResponse {
	out := rolloutWindowResponse{RolloutWindow: w}
	ok, why, next := w.Allows(now)
	out.OpenNow, out.Reason = ok, why
	if !next.IsZero() {
		out.OpensAt = &next
	}
	return out
}

// handleGetRolloutWindow reports when rollouts may widen on their own.
// Readable by every role, like the rollout page itself.
func (s *Server) handleGetRolloutWindow(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	win, err := s.db.GetRolloutWindow(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, windowResponse(win, time.Now()))
}

// handleSetRolloutWindow changes the promotion window or the freeze.
// Whoever may promote and halt rollouts may set when they move; audited.
func (s *Server) handleSetRolloutWindow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	var req store.RolloutWindow
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Timezone = strings.TrimSpace(req.Timezone)
	req.FreezeReason = strings.TrimSpace(req.FreezeReason)
	req.UpdatedAt = nil
	if req.FreezeUntil != nil && !req.FreezeUntil.After(time.Now()) {
		// A freeze that has already ended is no freeze.
		req.FreezeUntil, req.FreezeReason = nil, ""
	}
	if err := req.Validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	before, err := s.db.GetRolloutWindow(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uid := p.UserID
	if err := s.db.SetRolloutWindow(r.Context(), p.TenantID, req, &uid); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{
		"enabled": req.Enabled, "start_minute": req.StartMinute, "end_minute": req.EndMinute,
		"days": req.Days, "timezone": req.Timezone,
		"was_enabled": before.Enabled,
	}
	if req.FreezeUntil != nil {
		detail["freeze_until"] = req.FreezeUntil
		detail["freeze_reason"] = req.FreezeReason
	} else if before.FreezeUntil != nil {
		detail["freeze_lifted"] = true
	}
	s.auditOn(r, p, "rollout.window", "tenant", p.TenantID.String(), detail)

	saved, err := s.db.GetRolloutWindow(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, windowResponse(saved, time.Now()))
}
