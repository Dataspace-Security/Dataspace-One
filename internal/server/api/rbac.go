package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Fine-grained RBAC administration.
//
//	GET    /api/v1/rbac/permissions        the catalogue and the built-in role matrix (any signed-in caller)
//	GET    /api/v1/rbac/roles              custom roles (owner/admin, or rbac.manage),
//	                                       and the grants and edits waiting for approval
//	POST   /api/v1/rbac/roles              create one                      (rbac.manage)
//	PUT    /api/v1/rbac/roles/{name}       replace its permissions         (rbac.manage)
//	DELETE /api/v1/rbac/roles/{name}       delete it and its assignments   (rbac.manage)
//	GET    /api/v1/rbac/users/{id}/roles   a member's roles and effective permissions
//	PUT    /api/v1/rbac/users/{id}/roles   replace a member's custom roles (rbac.manage);
//	                                       {"add","remove"} instead changes only those
//
// A custom role only ADDS permissions to a member's built-in role. A caller
// can grant only permissions it holds itself, so rbac.manage can never be used
// to mint access its holder does not have. Permission strings are checked
// against the catalogue here, never in SQL.

var rbacRoleName = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,39}$`)

type rbacRoleBody struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

type rbacRoleJSON struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Holders is how many members hold the role directly; set on the list
	// only, so a delete can say who loses it.
	Holders *int `json:"holders,omitempty"`
}

func toRBACRoleJSON(r store.RBACRole) rbacRoleJSON {
	perms := slices.Clone(r.Permissions)
	if perms == nil {
		perms = []string{}
	}
	slices.Sort(perms)
	return rbacRoleJSON{Name: r.Name, Description: r.Description, Permissions: perms, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

// handleListPermissions returns the catalogue and what each built-in role
// holds, so the console can show both without hard-coding either.
func (s *Server) handleListPermissions(w http.ResponseWriter, r *http.Request) {
	if _, err := tenancy.FromContext(r.Context()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	builtIn := map[string][]string{}
	for _, role := range []string{"owner", "admin", "analyst", "auditor"} {
		builtIn[role] = rbac.BuiltIn(role).Slice()
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"permissions": rbac.Catalogue(), "built_in": builtIn})
}

// rbacReader admits what may read roles and assignments: an owner or admin,
// or anyone holding rbac.manage through a custom role.
func (s *Server) rbacReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, rbac.Set, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, nil, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, nil, false
	}
	if !p.IsAdmin() && !set.Has(rbac.RBACManage) {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, nil, false
	}
	p.ElevationGrantID = grant
	return p, set, true
}

// validateRolePermissions checks a role's permission list: non-empty, every
// string in the catalogue, and every one held by the caller.
func validateRolePermissions(perms []string, caller rbac.Set) string {
	if len(perms) == 0 {
		return "a role needs at least one permission"
	}
	if bad, ok := rbac.ValidateAll(perms); !ok {
		return "unknown permission " + `"` + bad + `"`
	}
	for _, p := range perms {
		if !caller.Has(rbac.Permission(p)) {
			return "you cannot grant " + p + ", which you do not hold yourself"
		}
	}
	return ""
}

func dedupeSorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Server) handleListRBACRoles(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.rbacReader(w, r)
	if !ok {
		return
	}
	roles, err := s.db.ListRBACRoles(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	holders, err := s.db.RBACRoleHolders(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]rbacRoleJSON, 0, len(roles))
	for _, role := range roles {
		j := toRBACRoleJSON(role)
		n := holders[role.Name]
		j.Holders = &n
		out = append(out, j)
	}
	// M-5: the custom-role grants and edits waiting for a second person, so
	// the page marks them after a reload as Members and SCIM groups do. A
	// failure to read them shows nothing waiting: the roles are what the
	// page is for.
	pending, err := s.db.PendingRBACGrants(r.Context(), p.TenantID)
	if err != nil {
		s.log.Warn("rbac: could not read waiting custom-role grants", "err", err)
		pending = []store.PendingRBACGrant{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"roles": out, "pending": pending})
}

func (s *Server) handleCreateRBACRole(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RBACManage)
	if !ok {
		return
	}
	var body rbacRoleBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if rbac.IsBuiltIn(body.Name) {
		writeError(w, r, http.StatusBadRequest, "owner, admin, analyst and auditor are built-in roles and cannot be redefined")
		return
	}
	if !rbacRoleName.MatchString(body.Name) {
		writeError(w, r, http.StatusBadRequest, "a role name is 2-40 characters: lowercase letters, digits, - and _, starting with a letter")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	perms := dedupeSorted(body.Permissions)
	if msg := validateRolePermissions(perms, set); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	role, err := s.db.CreateRBACRole(r.Context(), store.RBACRole{
		TenantID: p.TenantID, Name: body.Name, Description: body.Description,
		Permissions: perms, CreatedBy: &p.UserID,
	})
	if errors.Is(err, store.ErrRBACRoleExists) {
		writeError(w, r, http.StatusConflict, "a role with this name already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "rbac.role.create", "rbac_role", role.Name, map[string]any{"permissions": role.Permissions})
	writeJSON(w, r, http.StatusCreated, toRBACRoleJSON(role))
}

// rbacRoleUpdateBody is PUT /rbac/roles/{name}: the role's whole permission
// list, or -- what a held edit stores (M-6) -- the permissions to add and
// remove, applied to the role as it is when the edit lands, so an approval
// never undoes an edit made while it waited.
type rbacRoleUpdateBody struct {
	Description       string   `json:"description"`
	Permissions       []string `json:"permissions"`
	AddPermissions    []string `json:"add_permissions,omitempty"`
	RemovePermissions []string `json:"remove_permissions,omitempty"`
}

// applyDelta is have without remove, plus add, sorted and de-duplicated.
func applyDelta(have, add, remove []string) []string {
	out := make([]string, 0, len(have)+len(add))
	for _, h := range have {
		if !slices.Contains(remove, h) {
			out = append(out, h)
		}
	}
	return dedupeSorted(append(out, add...))
}

// setDiff is what is in a and not in b.
func setDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) handleUpdateRBACRole(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RBACManage)
	if !ok {
		return
	}
	var body rbacRoleUpdateBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := r.PathValue("name")
	cur, curErr := s.db.GetRBACRole(r.Context(), p.TenantID, name)
	if curErr != nil && !errors.Is(curErr, pgx.ErrNoRows) {
		s.fail(w, r, curErr)
		return
	}
	perms := dedupeSorted(body.Permissions)
	if body.AddPermissions != nil || body.RemovePermissions != nil {
		// A delta: on the role as it is now.
		perms = applyDelta(cur.Permissions, body.AddPermissions, body.RemovePermissions)
	}
	if msg := validateRolePermissions(perms, set); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	// Adding an admin-level permission to a role people below Admin hold is
	// the same Owner/Admin grant as assigning them such a role (N7).
	if curErr == nil {
		var added []string
		for _, perm := range rbac.AdminLevelIn(perms) {
			if !slices.Contains(cur.Permissions, perm) {
				added = append(added, perm)
			}
		}
		if len(added) > 0 {
			holders, err := s.db.RBACRoleHoldersBelowAdmin(r.Context(), p.TenantID, name)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if holders > 0 {
				// Held as a delta from the role as it is now (M-6): what
				// is approved is "add these, remove those", not a snapshot
				// that would drop a permission added while it waited.
				raw, _ := json.Marshal(rbacRoleUpdateBody{
					Description:       body.Description,
					Permissions:       perms,
					AddPermissions:    nonNil(setDiff(perms, cur.Permissions)),
					RemovePermissions: nonNil(setDiff(cur.Permissions, perms)),
				})
				if s.p8GateReplayParams(w, r, p, store.ChangeActionRoleGrantAdmin, replayParams{
					Route: "rbac.role_update", PathValues: map[string]string{"name": name},
					Summary: fmt.Sprintf("add %s to the custom role %s, held by %s below Admin",
						strings.Join(added, ", "), name, plural(holders, "person", "people")),
				}, raw) {
					return
				}
			}
		}
	}
	role, err := s.db.UpdateRBACRole(r.Context(), p.TenantID, name, body.Description, perms)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "rbac.role.update", "rbac_role", role.Name, map[string]any{"permissions": role.Permissions})
	writeJSON(w, r, http.StatusOK, toRBACRoleJSON(role))
}

// nonNil turns a nil slice into an empty one, so a stored delta always
// carries both lists and reads as a delta when replayed.
func nonNil(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (s *Server) handleDeleteRBACRole(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RBACManage)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.db.DeleteRBACRole(r.Context(), p.TenantID, name); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "rbac.role.delete", "rbac_role", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}

// rbacTarget resolves {id} to a current human member of the caller's tenant.
func (s *Server) rbacTarget(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.Member, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "not found")
		return store.Member{}, false
	}
	m, err := s.db.GetMember(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return store.Member{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Member{}, false
	}
	return m, true
}

// userRolesBody is the shared answer of GET and PUT /rbac/users/{id}/roles.
func (s *Server) userRolesBody(r *http.Request, p tenancy.Principal, m store.Member) (map[string]any, error) {
	assigned, err := s.db.ListUserRBACRoles(r.Context(), p.TenantID, m.ID)
	if err != nil {
		return nil, err
	}
	viaGroups, err := s.db.SCIMGroupRBACRoles(r.Context(), p.TenantID, m.ID)
	if err != nil {
		return nil, err
	}
	custom, err := s.db.UserCustomPermissions(r.Context(), p.TenantID, m.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"user_id":     m.ID,
		"built_in":    m.Role,
		"roles":       assigned,
		"group_roles": viaGroups,
		// The standing permissions: the built-in role plus custom roles, not
		// a time-boxed elevation, which is not a property of the member.
		"effective": rbac.Effective(m.Role, custom, false).Slice(),
	}, nil
}

func (s *Server) handleGetUserRBACRoles(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.rbacReader(w, r)
	if !ok {
		return
	}
	m, ok := s.rbacTarget(w, r, p)
	if !ok {
		return
	}
	body, err := s.userRolesBody(r, p, m)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, body)
}

func (s *Server) handleSetUserRBACRoles(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RBACManage)
	if !ok {
		return
	}
	m, ok := s.rbacTarget(w, r, p)
	if !ok {
		return
	}
	// The whole set of roles, or -- what a held assignment stores (M-6) --
	// the roles to add and remove, applied to the member's roles as they are
	// when it lands, so an approval never drops a role given meanwhile.
	var body struct {
		Roles  []string `json:"roles"`
		Add    []string `json:"add,omitempty"`
		Remove []string `json:"remove,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	var addedElevating, addedNames []string
	have, err := s.db.ListUserRBACRoles(r.Context(), p.TenantID, m.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	want := dedupeSorted(body.Roles)
	if body.Add != nil || body.Remove != nil {
		want = applyDelta(have, body.Add, body.Remove)
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Granting a role the caller does not fully hold would let rbac.manage
	// mint access its holder lacks. Roles the member already has are not
	// re-checked: keeping them is not a grant.
	for _, name := range want {
		if slices.Contains(have, name) {
			continue
		}
		role, err := s.db.GetRBACRole(r.Context(), p.TenantID, name)
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusBadRequest, `no such role "`+name+`"`)
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, perm := range role.Permissions {
			if !set.Has(rbac.Permission(perm)) {
				writeError(w, r, http.StatusForbidden, "you cannot grant role "+name+": it includes "+perm+", which you do not hold yourself")
				return
			}
		}
		// A custom role holding admin-level permissions makes someone below
		// Admin Owner/Admin-equivalent: the same Owner/Admin grant as making
		// them an Admin, waiting for a second person when the workspace asks
		// (N7). Only for a role being added, and only for someone the
		// built-in role does not already give those permissions.
		if !adminRole(m.Role) {
			if elevating := rbac.AdminLevelIn(role.Permissions); len(elevating) > 0 {
				addedElevating = append(addedElevating, name+" ("+strings.Join(elevating, ", ")+")")
				addedNames = append(addedNames, name)
			}
		}
	}
	if len(addedElevating) > 0 {
		// Held as a delta from the member's roles now (M-6).
		raw, _ := json.Marshal(map[string]any{
			"roles": want, "add": nonNil(setDiff(want, have)), "remove": nonNil(setDiff(have, want)),
		})
		if s.p8GateReplayParams(w, r, p, store.ChangeActionRoleGrantAdmin, replayParams{
			Route: "rbac.user_roles", PathValues: map[string]string{"id": m.ID.String()},
			CustomRoles: addedNames,
			Summary: "give " + m.Email + " the custom role " + strings.Join(addedElevating, "; ") +
				", which makes them Owner- or Admin-equivalent",
		}, raw) {
			return
		}
	}
	err = s.db.SetUserRBACRoles(r.Context(), p.TenantID, m.ID, want, &p.UserID)
	switch {
	case errors.Is(err, store.ErrRBACRoleUnknown):
		writeError(w, r, http.StatusBadRequest, "no such role")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "rbac.assign", "user", m.ID.String(), map[string]any{"email": m.Email, "roles": want, "previous": have})
	out, err := s.userRolesBody(r, p, m)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}
