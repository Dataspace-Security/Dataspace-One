package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Break-glass: time-boxed, reason-required elevation. See
// internal/server/breakglass for the rules.
//
//	POST /api/v1/break-glass              {reason, minutes}   breakglass.request -> 201 grant
//	GET  /api/v1/break-glass              own grants; breakglass.view sees the tenant's;
//	                                      may_request says whether the caller could ask
//	POST /api/v1/break-glass/{id}/revoke  the holder, or breakglass.revoke
//
// This is not the SSO recovery session (Principal.BreakGlass).

type breakGlassBody struct {
	Reason  string `json:"reason"`
	Minutes int    `json:"minutes"`
}

func (s *Server) handleActivateBreakGlass(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.BreakglassRequest)
	if !ok {
		return
	}
	var body breakGlassBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !s.requireStepUp(w, r, p, "breakglass.activate") {
		return
	}
	settings, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if settings.BreakglassTwoPerson {
		// The two-person rule (0131): nothing elevates yet. The request is
		// validated, queued as a change approval and every owner and admin
		// told; the executor the approval runs (breakglass_approvals.go)
		// creates the grant when the second person approves it.
		if len(strings.TrimSpace(body.Reason)) < breakglass.MinReasonLen {
			writeError(w, r, http.StatusBadRequest, breakglass.ErrReasonTooShort.Error())
			return
		}
		limit := settings.BreakglassMaxMinutes
		if limit == 0 {
			limit = int(breakglass.MaxDuration / time.Minute)
		}
		if err := breakglass.ValidateMinutes(body.Minutes, limit); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		a, err := s.changes.Request(r.Context(), p, store.ChangeActionBreakGlassActivate,
			breakGlassActivateParams{Reason: body.Reason, Minutes: body.Minutes, ClientIP: clientIP(r)},
			body.Reason)
		if err != nil {
			s.changeError(w, r, err)
			return
		}
		s.breakglass.RequestedAlert(r.Context(), p.TenantID, p.Email, a.ID.String())
		writeJSON(w, r, http.StatusAccepted, map[string]any{"queued": true, "change_approval": a})
		return
	}
	g, err := s.breakglass.Activate(r.Context(), p, body.Reason, body.Minutes, clientIP(r))
	switch {
	case err == nil:
		writeJSON(w, r, http.StatusCreated, g)
	case errors.Is(err, breakglass.ErrReasonTooShort), errors.Is(err, breakglass.ErrTooLong),
		errors.Is(err, breakglass.ErrBadDuration):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, breakglass.ErrAuditor):
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
	case errors.Is(err, breakglass.ErrAlreadyActive):
		writeError(w, r, http.StatusConflict, err.Error())
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) handleListBreakGlass(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var only *uuid.UUID
	if !set.Has(rbac.BreakglassView) {
		only = &p.UserID
	}
	rows, err := s.db.ListBreakGlass(r.Context(), p.TenantID, only, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"grants": rows,
		// BG-1: whether this caller could start emergency access at all --
		// the permission (built in for the analyst, or from a custom role)
		// and not an auditor, whom Activate refuses whatever role adds. The
		// console offers the form only when it is true, rather than let an
		// owner type a reason into a request the server always refuses.
		"may_request": set.Has(rbac.BreakglassRequest) && p.Role != "auditor",
	})
}

func (s *Server) handleRevokeBreakGlass(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed grant id")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body struct {
		Why string `json:"why"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &body); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed body")
			return
		}
	}
	g, err := s.breakglass.Revoke(r.Context(), p, id, body.Why, set.Has(rbac.BreakglassRevoke))
	switch {
	case err == nil:
		writeJSON(w, r, http.StatusOK, g)
	case errors.Is(err, store.ErrBreakGlassNotFound):
		writeError(w, r, http.StatusNotFound, "grant not found")
	case errors.Is(err, breakglass.ErrNotAllowed):
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
	case errors.Is(err, store.ErrBreakGlassNotLive):
		writeError(w, r, http.StatusConflict, "this grant has already ended")
	default:
		s.fail(w, r, err)
	}
}
