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

// Elevation is what a caller's live grants add right now: Admin is a
// break-glass grant (the admin set, through rbac.Effective's elevated path);
// Permissions are a just-in-time grant's exact permissions (rbac.WithJIT).
// GrantID is the grant the request is acting under, named on every audit row
// it writes: the break-glass grant when there is one, else the JIT grant
// that expires last.
type Elevation struct {
	GrantID     uuid.UUID
	Admin       bool
	Permissions []rbac.Permission
}

// PermissionElevator is the general form of ElevationChecker (PRD 16): an
// ElevationChecker that also implements it is asked this instead, so a grant
// can add less than the whole admin set. Break-glass alone implements only
// ElevationChecker and reads as Admin.
type PermissionElevator interface {
	ActiveElevation(ctx context.Context, tenantID, userID uuid.UUID) (Elevation, bool)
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
	var el Elevation
	switch e := s.elevation.(type) {
	case nil:
	case PermissionElevator:
		el, _ = e.ActiveElevation(ctx, p.TenantID, p.UserID)
	default:
		if id, ok := e.ActiveGrant(ctx, p.TenantID, p.UserID); ok {
			el = Elevation{GrantID: id, Admin: true}
		}
	}
	set := rbac.Effective(p.Role, custom, el.Admin)
	if len(el.Permissions) > 0 && rbac.IsBuiltIn(p.Role) {
		set = rbac.WithJIT(set, el.Permissions)
	}
	return set, el.GrantID, nil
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
