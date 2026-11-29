package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SCIM 2.0 Groups (RFC 7643 section 4.2). The same credential and the same
// scim.manage permission as the Users resource (scimPrincipal).
//
// A group is how an identity provider says "these people are auditors".
// Membership changes recompute each affected member's role as the
// highest-ranking built-in role among their groups (store.RecomputeRoleFromGroups):
// never owner, never promoting anyone to owner, and leaving a person alone when
// none of their groups carries a role.
//
// The role mapping is not part of the standard Group schema, so it lives in a
// documented extension, urn:dssone:params:scim:schemas:extension:2.0:Group:
//
//	{"role": "admin|analyst|auditor", "rbacRole": "<custom role name>"}
//
// role maps members to a built-in role; rbacRole makes members hold a
// tenant-defined RBAC role (FEAT-003, /api/v1/rbac/roles) in addition. Both
// are optional and cleared by an empty string. An identity provider that does
// not know the extension simply never sends it, and PUT/PATCH leave a mapping
// an administrator set alone.

const (
	scimGroupSchema    = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimGroupExtSchema = "urn:dssone:params:scim:schemas:extension:2.0:Group"
)

var (
	scimGroupFilter = regexp.MustCompile(`(?i)^\s*displayName\s+eq\s+"([^"]*)"\s*$`)
	// scimMemberPath is the Azure AD / Entra form of removing one member.
	scimMemberPath = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)
)

type scimGroupExtBody struct {
	Role     *string `json:"role"`
	RBACRole *string `json:"rbacRole"`
}

type scimGroupMemberBody struct {
	Value string `json:"value"`
}

type scimGroupBody struct {
	Schemas     []string               `json:"schemas"`
	DisplayName string                 `json:"displayName"`
	ExternalID  *string                `json:"externalId"`
	Members     *[]scimGroupMemberBody `json:"members"`
	Ext         *scimGroupExtBody      `json:"urn:dssone:params:scim:schemas:extension:2.0:Group"`
}

// scimGroupJSON is a group as SCIM serves it. pending, when it holds the
// group, adds pendingRole and pendingApprovalId to the extension: an Admin
// mapping the push asked for that waits for a second person (read-only;
// ignored when an identity provider echoes it back).
func scimGroupJSON(g store.SCIMGroup, pending map[uuid.UUID]store.PendingGroupRole) map[string]any {
	members := make([]map[string]any, 0, len(g.Members))
	for _, id := range g.Members {
		members = append(members, map[string]any{"value": id.String(), "$ref": "/scim/v2/Users/" + id.String()})
	}
	out := map[string]any{
		"schemas":     []string{scimGroupSchema, scimGroupExtSchema},
		"id":          g.ID.String(),
		"displayName": g.DisplayName,
		"members":     members,
		"meta": map[string]any{
			"resourceType": "Group",
			"created":      g.CreatedAt.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Groups/" + g.ID.String(),
		},
	}
	if g.ExternalID != nil {
		out["externalId"] = *g.ExternalID
	}
	ext := map[string]any{}
	if g.Role != nil {
		ext["role"] = *g.Role
	}
	if g.RBACRole != nil {
		ext["rbacRole"] = *g.RBACRole
	}
	if pg, ok := pending[g.ID]; ok {
		ext["pendingRole"] = pg.Role
		ext["pendingApprovalId"] = pg.ApprovalID.String()
	}
	out[scimGroupExtSchema] = ext
	return out
}

func parseGroupMembers(ms []scimGroupMemberBody) ([]uuid.UUID, error) {
	out := make([]uuid.UUID, 0, len(ms))
	for _, m := range ms {
		id, err := uuid.Parse(strings.TrimSpace(m.Value))
		if err != nil {
			return nil, errors.New("a member's value must be a user id returned by /Users")
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// trimmedOrNil maps the extension's "" to nil (clear the mapping).
func trimmedOrNil(v string) *string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return &v
}

// applyGroupExt validates the extension values and records them on ch. A role
// must be one the identity provider may assign (never owner); an rbacRole must
// name a role the tenant has defined that the SCIM principal fully holds.
//
// The holder-of-every-permission check mirrors the direct role-grant API
// (SetUserRBACRoles in rbac.go): a group's rbacRole lands on every member, so
// letting a key mint a role it does not itself hold would widen access beyond
// what the key is entitled to. A role the principal already holds in full is
// still admitted -- keeping a grant is not making one.
func (s *Server) applyGroupExt(r *http.Request, p tenancy.Principal, ext scimGroupExtBody, ch *store.SCIMGroupChange) error {
	if ext.Role != nil {
		role := trimmedOrNil(strings.ToLower(*ext.Role))
		if role != nil && !slices.Contains(scimRoles, *role) {
			return errors.New("role must be admin, analyst or auditor; owner is granted in the console")
		}
		ch.SetRole, ch.Role = true, role
	}
	if ext.RBACRole != nil {
		name := trimmedOrNil(*ext.RBACRole)
		if name != nil {
			role, err := s.db.GetRBACRole(r.Context(), p.TenantID, *name)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return errors.New("rbacRole names no role defined in this workspace")
			case err != nil:
				return err
			}
			set, _, err := s.effectivePermissions(r.Context(), p)
			if err != nil {
				return err
			}
			for _, perm := range role.Permissions {
				if !set.Has(rbac.Permission(perm)) {
					return errors.New("rbacRole grants a role that includes " + perm + ", which this key does not hold")
				}
			}
			// A custom role with admin-level permissions makes the group's
			// members Owner/Admin-equivalent. While that needs a second
			// person, a push cannot hand it out: it is refused, and the role
			// is given in the console, where it waits for approval (N7).
			if elevating := rbac.AdminLevelIn(role.Permissions); len(elevating) > 0 {
				held, err := s.adminGrantHeld(r.Context(), p.TenantID)
				if err != nil {
					return err
				}
				if held {
					return errors.New("rbacRole grants a role that includes " + strings.Join(elevating, ", ") +
						", which makes members Owner- or Admin-equivalent; while that needs a second person, give it in the console")
				}
			}
		}
		ch.SetRBACRole, ch.RBACRole = true, name
	}
	return nil
}

// scimGroupStoreError maps a store error to its SCIM answer; false means it
// was not one of the expected conditions and the caller should s.fail it.
func scimGroupStoreError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeSCIMError(w, http.StatusNotFound, "", "no such group")
	case errors.Is(err, store.ErrSCIMGroupExists):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "a group with this displayName already exists")
	case errors.Is(err, store.ErrSCIMMemberUnknown):
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "every member must be a current user of this workspace")
	default:
		return false
	}
	return true
}

func (s *Server) scimGroupID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "no such group")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) handleSCIMListGroups(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	name := ""
	if f := r.URL.Query().Get("filter"); f != "" {
		m := scimGroupFilter.FindStringSubmatch(f)
		if m == nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidFilter", `only displayName eq "..." is supported`)
			return
		}
		name = m[1]
		if name == "" {
			// An empty value would read as "no filter" below; it matches nothing.
			writeSCIM(w, http.StatusOK, map[string]any{
				"schemas": []string{scimListSchema}, "totalResults": 0,
				"itemsPerPage": 0, "startIndex": 1, "Resources": []map[string]any{},
			})
			return
		}
	}
	groups, err := s.db.ListSCIMGroups(r.Context(), p.TenantID, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	total := len(groups)
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if start < 1 {
		start = 1
	}
	count, err := strconv.Atoi(r.URL.Query().Get("count"))
	if err != nil || count < 0 || count > 200 {
		count = 200
	}
	pending := s.pendingGroupRoles(r.Context(), p.TenantID)
	page := []map[string]any{}
	for i := start - 1; i < len(groups) && len(page) < count; i++ {
		page = append(page, scimGroupJSON(groups[i], pending))
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total,
		"itemsPerPage": len(page), "startIndex": start, "Resources": page,
	})
}

// handleConsoleSCIMGroups is the read-only console view of the SCIM groups
// and their role mappings (M-7): an Owner or Admin reviewing which directory
// groups map to which roles -- a routine access-review task -- reads them
// with their own session, without minting and pasting a SCIM key (which,
// with the Owner/Admin gate on, itself needed a second person). Writes stay
// with the identity provider's key. The answer is the SCIM list shape, so
// the console reads both the same way.
//
//	GET /api/v1/scim-groups   owner, admin, or scim.manage through a custom role
func (s *Server) handleConsoleSCIMGroups(w http.ResponseWriter, r *http.Request) {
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
	if !p.IsAdmin() && !set.Has(rbac.SCIMManage) {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	groups, err := s.db.ListSCIMGroups(r.Context(), p.TenantID, "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pending := s.pendingGroupRoles(r.Context(), p.TenantID)
	page := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		page = append(page, scimGroupJSON(g, pending))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": len(page),
		"itemsPerPage": len(page), "startIndex": 1, "Resources": page,
	})
}

func (s *Server) handleSCIMGetGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	id, ok := s.scimGroupID(w, r)
	if !ok {
		return
	}
	g, err := s.db.GetSCIMGroup(r.Context(), p.TenantID, id)
	if err != nil {
		if !scimGroupStoreError(w, err) {
			s.fail(w, r, err)
		}
		return
	}
	writeSCIM(w, http.StatusOK, scimGroupJSON(g, s.pendingGroupRoles(r.Context(), p.TenantID)))
}

// pendingGroupRoles reads the groups' waiting Admin mappings; a failure
// reads as none, so a group is never refused over its marker.
func (s *Server) pendingGroupRoles(ctx context.Context, tenantID uuid.UUID) map[uuid.UUID]store.PendingGroupRole {
	pending, err := s.db.PendingSCIMGroupRoles(ctx, tenantID)
	if err != nil {
		s.log.Warn("could not read pending SCIM group mappings", "tenant", tenantID, "err", err)
		return nil
	}
	return pending
}

func (s *Server) handleSCIMCreateGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	var body scimGroupBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	name := strings.TrimSpace(body.DisplayName)
	if name == "" || len(name) > 200 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required (at most 200 characters)")
		return
	}
	g := store.SCIMGroup{TenantID: p.TenantID, DisplayName: name}
	if body.ExternalID != nil {
		g.ExternalID = trimmedOrNil(*body.ExternalID)
	}
	if body.Members != nil {
		ids, err := parseGroupMembers(*body.Members)
		if err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
		g.Members = ids
	}
	if body.Ext != nil {
		var ch store.SCIMGroupChange
		if err := s.applyGroupExt(r, p, *body.Ext, &ch); err != nil {
			s.scimGroupExtError(w, r, err)
			return
		}
		g.Role, g.RBACRole = ch.Role, ch.RBACRole
	}
	// M1: an Admin mapping waits for a second person when the workspace asks
	// for one; the group is created without it meanwhile.
	held, err := s.adminGrantHeld(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	heldMapping := held && g.Role != nil && adminRole(*g.Role)
	if heldMapping {
		g.Role = nil
	}
	hold := &store.AdminHold{Hold: held}
	created, err := s.db.CreateSCIMGroup(store.WithAdminHold(r.Context(), hold), g)
	if err != nil {
		if !scimGroupStoreError(w, err) {
			s.fail(w, r, err)
		}
		return
	}
	s.afterGroupRecompute(r.Context(), p, created.ID, created.DisplayName, hold)
	if heldMapping {
		s.holdSCIMGroupRole(r, p, created)
	}
	s.auditOn(r, p, "scim.group.create", "scim_group", created.ID.String(), map[string]any{
		"display_name": created.DisplayName, "members": len(created.Members),
		"role": derefString(created.Role), "rbac_role": derefString(created.RBACRole),
	})
	writeSCIM(w, http.StatusCreated, scimGroupJSON(created, s.pendingGroupRoles(r.Context(), p.TenantID)))
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// scimGroupExtError answers a bad extension value: our own validation
// messages are the client's mistake (400), a permission refusal the caller
// cannot widen past is a 403, and anything else is ours (500).
func (s *Server) scimGroupExtError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case strings.HasPrefix(err.Error(), "rbacRole grants a role"):
		// The key may not mint a role it does not fully hold; this mirrors
		// the 403 the direct role-grant API returns for the same act.
		writeSCIMError(w, http.StatusForbidden, "", err.Error())
	case strings.HasPrefix(err.Error(), "role ") || strings.HasPrefix(err.Error(), "rbacRole "):
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
	default:
		s.fail(w, r, err)
	}
}

// updateGroup applies a change, audits it and answers with the group.
func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request, p tenancy.Principal, id uuid.UUID, ch store.SCIMGroupChange, action string) {
	held, err := s.adminGrantHeld(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// M1: mapping the group to Admin (when it is not already) waits for a
	// second person; everything else in the push applies now.
	heldMapping := false
	if held && ch.SetRole && ch.Role != nil && adminRole(*ch.Role) {
		cur, err := s.db.GetSCIMGroup(r.Context(), p.TenantID, id)
		if err != nil {
			if !scimGroupStoreError(w, err) {
				s.fail(w, r, err)
			}
			return
		}
		if cur.Role == nil || !adminRole(*cur.Role) {
			ch.SetRole, ch.Role, heldMapping = false, nil, true
		}
	}
	hold := &store.AdminHold{Hold: held}
	g, affected, err := s.db.UpdateSCIMGroup(store.WithAdminHold(r.Context(), hold), p.TenantID, id, ch)
	if err != nil {
		if !scimGroupStoreError(w, err) {
			s.fail(w, r, err)
		}
		return
	}
	s.afterGroupRecompute(r.Context(), p, g.ID, g.DisplayName, hold)
	if heldMapping {
		s.holdSCIMGroupRole(r, p, g)
	}
	s.auditOn(r, p, action, "scim_group", g.ID.String(), map[string]any{
		"display_name": g.DisplayName, "members": len(g.Members), "users_affected": len(affected),
		"role": derefString(g.Role), "rbac_role": derefString(g.RBACRole),
	})
	writeSCIM(w, http.StatusOK, scimGroupJSON(g, s.pendingGroupRoles(r.Context(), p.TenantID)))
}

// handleSCIMReplaceGroup is PUT: displayName, externalId and members as the
// identity provider holds them. A members list that is absent is left alone.
func (s *Server) handleSCIMReplaceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	id, ok := s.scimGroupID(w, r)
	if !ok {
		return
	}
	var body scimGroupBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	name := strings.TrimSpace(body.DisplayName)
	if name == "" || len(name) > 200 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required (at most 200 characters)")
		return
	}
	ch := store.SCIMGroupChange{DisplayName: &name}
	if body.ExternalID != nil {
		ch.SetExternalID, ch.ExternalID = true, trimmedOrNil(*body.ExternalID)
	}
	if body.Members != nil {
		ids, err := parseGroupMembers(*body.Members)
		if err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
		ch.ReplaceMembers = &ids
	}
	if body.Ext != nil {
		if err := s.applyGroupExt(r, p, *body.Ext, &ch); err != nil {
			s.scimGroupExtError(w, r, err)
			return
		}
	}
	s.updateGroup(w, r, p, id, ch, "scim.group.replace")
}

// groupPatch accumulates PATCH operations in order, so "add x then remove x"
// and "remove x then add x" end up as the last one said.
type groupPatch struct{ ch store.SCIMGroupChange }

func (g *groupPatch) add(ids []uuid.UUID) {
	for _, id := range ids {
		g.ch.Remove = slices.DeleteFunc(g.ch.Remove, func(x uuid.UUID) bool { return x == id })
		if !slices.Contains(g.ch.Add, id) {
			g.ch.Add = append(g.ch.Add, id)
		}
	}
}

func (g *groupPatch) remove(ids []uuid.UUID) {
	for _, id := range ids {
		g.ch.Add = slices.DeleteFunc(g.ch.Add, func(x uuid.UUID) bool { return x == id })
		if !slices.Contains(g.ch.Remove, id) {
			g.ch.Remove = append(g.ch.Remove, id)
		}
	}
}

func (g *groupPatch) replace(ids []uuid.UUID) {
	g.ch.ReplaceMembers = &ids
	g.ch.Add, g.ch.Remove = nil, nil
}

func memberIDs(raw json.RawMessage) ([]uuid.UUID, error) {
	var ms []scimGroupMemberBody
	if err := json.Unmarshal(raw, &ms); err != nil {
		return nil, errors.New("members must be a list of {\"value\": userId}")
	}
	return parseGroupMembers(ms)
}

// handleSCIMPatchGroup is PATCH, in the forms Okta and Azure AD send:
// add/remove/replace on members (a list, or the members[value eq "id"] path
// for one), displayName, externalId and the role-mapping extension, with or
// without a path.
func (s *Server) handleSCIMPatchGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	id, ok := s.scimGroupID(w, r)
	if !ok {
		return
	}
	var body struct {
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	var (
		gp  groupPatch
		ext scimGroupExtBody
		// extSet is whether any extension value arrived at all.
		extSet bool
	)
	extPath := strings.ToLower(scimGroupExtSchema)
	apply := func(op, path string, raw json.RawMessage) error {
		lp := strings.ToLower(path)
		str := func() (string, error) {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return "", errors.New(path + " must be a string")
			}
			return v, nil
		}
		switch {
		case lp == "members":
			switch op {
			case "add":
				ids, err := memberIDs(raw)
				if err != nil {
					return err
				}
				gp.add(ids)
			case "replace":
				ids, err := memberIDs(raw)
				if err != nil {
					return err
				}
				gp.replace(ids)
			case "remove":
				if len(raw) == 0 || string(raw) == "null" {
					gp.replace([]uuid.UUID{})
					return nil
				}
				ids, err := memberIDs(raw)
				if err != nil {
					return err
				}
				gp.remove(ids)
			}
		case scimMemberPath.MatchString(path):
			if op == "remove" {
				m := scimMemberPath.FindStringSubmatch(path)
				mid, err := uuid.Parse(m[1])
				if err != nil {
					return errors.New("a member's value must be a user id returned by /Users")
				}
				gp.remove([]uuid.UUID{mid})
			}
		case lp == "displayname" && op != "remove":
			v, err := str()
			if err != nil {
				return err
			}
			v = strings.TrimSpace(v)
			if v == "" || len(v) > 200 {
				return errors.New("displayName is required (at most 200 characters)")
			}
			gp.ch.DisplayName = &v
		case lp == "externalid" && op != "remove":
			v, err := str()
			if err != nil {
				return err
			}
			gp.ch.SetExternalID, gp.ch.ExternalID = true, trimmedOrNil(v)
		case lp == extPath+":role" || lp == extPath+":rbacrole":
			v, err := str()
			if err != nil {
				return err
			}
			extSet = true
			if strings.HasSuffix(lp, ":role") {
				ext.Role = &v
			} else {
				ext.RBACRole = &v
			}
		case lp == extPath:
			var e scimGroupExtBody
			if err := json.Unmarshal(raw, &e); err != nil {
				return errors.New("the extension value must be an object")
			}
			extSet = true
			if e.Role != nil {
				ext.Role = e.Role
			}
			if e.RBACRole != nil {
				ext.RBACRole = e.RBACRole
			}
		}
		return nil // attributes this product does not hold are ignored
	}
	for _, op := range body.Operations {
		o := strings.ToLower(op.Op)
		if o != "add" && o != "remove" && o != "replace" {
			writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "op must be add, remove or replace")
			return
		}
		if op.Path == "" {
			// No path: the value is an object of attributes.
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "a path-less operation needs an object value")
				return
			}
			for k, v := range obj {
				if err := apply(o, k, v); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
					return
				}
			}
			continue
		}
		if err := apply(o, op.Path, op.Value); err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
	}
	if extSet {
		if err := s.applyGroupExt(r, p, ext, &gp.ch); err != nil {
			s.scimGroupExtError(w, r, err)
			return
		}
	}
	s.updateGroup(w, r, p, id, gp.ch, "scim.group.update")
}

func (s *Server) handleSCIMDeleteGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	id, ok := s.scimGroupID(w, r)
	if !ok {
		return
	}
	g, err := s.db.GetSCIMGroup(r.Context(), p.TenantID, id)
	if err != nil {
		if !scimGroupStoreError(w, err) {
			s.fail(w, r, err)
		}
		return
	}
	held, err := s.adminGrantHeld(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Leaving a group can leave someone's highest remaining group an Admin
	// one: the same hold applies.
	hold := &store.AdminHold{Hold: held}
	members, err := s.db.RemoveSCIMGroup(store.WithAdminHold(r.Context(), hold), p.TenantID, id, time.Now())
	if err != nil {
		if !scimGroupStoreError(w, err) {
			s.fail(w, r, err)
		}
		return
	}
	s.afterGroupRecompute(r.Context(), p, g.ID, g.DisplayName, hold)
	s.auditOn(r, p, "scim.group.delete", "scim_group", id.String(), map[string]any{
		"display_name": g.DisplayName, "users_affected": len(members),
	})
	w.WriteHeader(http.StatusNoContent)
}

// holdSCIMGroupRole files the Admin mapping a SCIM push asked for on g, once
// however often the identity provider pushes it.
func (s *Server) holdSCIMGroupRole(r *http.Request, p tenancy.Principal, g store.SCIMGroup) {
	body, _ := json.Marshal(map[string]string{"role": "admin"})
	summary := fmt.Sprintf("map SCIM group %q to Admin, so its members become Admins", g.DisplayName)
	reason := fmt.Sprintf("The identity provider's SCIM push maps group %q to Admin. The group was saved without that mapping until another member of this workspace approves.", g.DisplayName)
	// Refused (denied, or left to expire) within the cool-off: the same
	// push is not a new question (NEW-M1).
	if _, refused, err := s.db.RecentlyRefusedReplay(r.Context(), p.TenantID, store.ChangeActionRoleGrantAdmin, "scim.group_role",
		map[string]string{"id": g.ID.String()}, body, "scim", "", time.Now().Add(-elevationRefusalCooldown), true); err != nil {
		s.log.Error("could not read earlier decisions on a SCIM group's Admin mapping; the group keeps its current mapping",
			"tenant", p.TenantID, "group", g.ID, "err", err)
		return
	} else if refused {
		return
	}
	id, dedup, err := s.requestPlainReplay(r.Context(), p, replayParams{
		Route: "scim.group_role", PathValues: map[string]string{"id": g.ID.String()},
		Plain: body, Summary: summary, Role: "admin", Via: "scim",
	}, reason)
	if err != nil {
		s.log.Error("could not file the approval for a SCIM group's Admin mapping; the group keeps its current mapping",
			"tenant", p.TenantID, "group", g.ID, "err", err)
		return
	}
	s.auditOn(r, p, "scim.group.role_held", "scim_group", g.ID.String(), map[string]any{
		"display_name": g.DisplayName, "role": "admin", "approval_id": id.String(), "already_waiting": dedup,
	})
}
