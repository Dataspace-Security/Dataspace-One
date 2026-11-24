package api

import (
	"errors"
	"net/http"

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
//	GET  /api/v1/break-glass              own grants; breakglass.view sees the tenant's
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
	writeJSON(w, r, http.StatusOK, map[string]any{"grants": rows})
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
