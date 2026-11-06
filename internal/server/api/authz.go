package api

import (
	"context"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// ElevationChecker reports whether a user currently holds an active,
// time-boxed elevation grant, and which one. It is supplied by the elevation
// feature through SetElevation; until then require sees no grants.
type ElevationChecker interface {
	ActiveGrant(ctx context.Context, tenantID, userID uuid.UUID) (uuid.UUID, bool)
}

// SetElevation installs the elevation hook. Call it before the server starts
// serving; it is not safe to change while requests are in flight.
func (s *Server) SetElevation(e ElevationChecker) { s.elevation = e }

// effectivePermissions computes what a principal may do right now: the
// built-in role, plus its custom roles, plus an active elevation grant. Every
// input is read per call -- nothing is cached across requests -- so removing
// an assignment, deleting a role or revoking a grant is effective on the very
// next request. The grant id is uuid.Nil when none is active.
func (s *Server) effectivePermissions(ctx context.Context, p tenancy.Principal) (rbac.Set, uuid.UUID, error) {
	custom, err := s.db.UserCustomPermissions(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, uuid.Nil, err
	}
	var grant uuid.UUID
	if s.elevation != nil {
		if id, ok := s.elevation.ActiveGrant(ctx, p.TenantID, p.UserID); ok {
			grant = id
		}
	}
	return rbac.Effective(p.Role, custom, grant != uuid.Nil), grant, nil
}

// require is the permission guard. It resolves the principal (401 when there
// is none), computes its effective permission set and answers 403
// "insufficient permissions" unless perm is in it -- deny by default, so a
// failure to compute the set denies too (500, never an allow).
//
// A denial writes an authz.denied audit entry naming the permission and
// nothing else. On success the returned principal carries ElevationGrantID
// when the request is acting under a grant, so every audit entry the handler
// writes says so. A service-account principal is evaluated the same way as a
// human (its role plus its assignments); the scope middleware has already run.
func (s *Server) require(w http.ResponseWriter, r *http.Request, perm rbac.Permission) (tenancy.Principal, bool) {
	return s.requireWith(w, r, perm, "insufficient permissions")
}

// requireWith is require with the 403 message a handler already answered
// with, for the few guards whose refusal text is part of the console's
// behaviour (the owner-only billing acts).
func (s *Server) requireWith(w http.ResponseWriter, r *http.Request, perm rbac.Permission, denyMsg string) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, false
	}
	if !set.Has(perm) {
		s.auditOn(r, p, "authz.denied", "permission", string(perm), map[string]any{"permission": string(perm)})
		writeError(w, r, http.StatusForbidden, denyMsg)
		return tenancy.Principal{}, false
	}
	p.ElevationGrantID = grant
	return p, true
}
