package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// SCIM 2.0 user provisioning (RFC 7643, RFC 7644): how Okta, Azure AD
// (Entra ID) and OneLogin create a console account the day someone joins
// and suspend it the day they leave. Authenticated with an API key scoped
// "scim" -- a human's token is not a provisioning credential, and an
// unscoped legacy key is not either.
//
// The rules are the Members page's: deactivating suspends the account and
// ends its sessions at once; deleting removes it (the row stays for the
// audit log, and provisioning the address again brings it back); SCIM
// cannot grant owner, and cannot suspend or remove the last owner. Every
// change is audited as the key's service account.

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimContentType = "application/scim+json"
	scimScope       = "scim"
)

// scimRoles are what an identity provider may assign. Not owner: only an
// owner grants owner, in the console.
var scimRoles = []string{"admin", "analyst", "auditor"}

var scimFilter = regexp.MustCompile(`(?i)^\s*userName\s+eq\s+"([^"]*)"\s*$`)

func writeSCIM(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		body["scimType"] = scimType
	}
	writeSCIM(w, status, body)
}

// scimPrincipal admits only a service-account key scoped "scim".
func (s *Server) scimPrincipal(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid credentials")
		return p, false
	}
	if p.ServiceAccountTokenID == uuid.Nil || !slices.Contains(p.Scopes, scimScope) {
		writeSCIMError(w, http.StatusForbidden, "",
			"SCIM needs an API key scoped \"scim\" (Settings › API keys)")
		return p, false
	}
	// The key must also hold scim.manage through the effective permission
	// set: the scope says what the key may reach, the service account's role
	// says what it may do. apiKeyRole gives a scim key admin; a key whose
	// service account was demoted to analyst is refused here.
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.log.Error("scim: could not compute the key's permissions", "err", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return p, false
	}
	if !set.Has(rbac.SCIMManage) {
		s.auditOn(r, p, "authz.denied", "permission", string(rbac.SCIMManage), map[string]any{"permission": string(rbac.SCIMManage)})
		writeSCIMError(w, http.StatusForbidden, "",
			"the API key's service account does not hold scim.manage (it needs the owner or admin role)")
		return p, false
	}
	p.ElevationGrantID = grant
	return p, true
}

type scimUserBody struct {
	Schemas     []string `json:"schemas"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName"`
	Name        struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Active *bool `json:"active"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Roles []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	} `json:"roles"`
}

func (b scimUserBody) email() string {
	if e := strings.TrimSpace(b.UserName); strings.Contains(e, "@") {
		return e
	}
	for _, e := range b.Emails {
		if e.Primary && strings.Contains(e.Value, "@") {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range b.Emails {
		if strings.Contains(e.Value, "@") {
			return strings.TrimSpace(e.Value)
		}
	}
	return ""
}

func (b scimUserBody) displayName() string {
	switch {
	case strings.TrimSpace(b.DisplayName) != "":
		return strings.TrimSpace(b.DisplayName)
	case strings.TrimSpace(b.Name.Formatted) != "":
		return strings.TrimSpace(b.Name.Formatted)
	}
	return strings.TrimSpace(b.Name.GivenName + " " + b.Name.FamilyName)
}

// role is the provisioned role: the primary one sent, else analyst -- the
// least role that can work an incident, which is what most accounts an
// identity provider creates are for.
func (b scimUserBody) role() (string, error) {
	if len(b.Roles) == 0 {
		return "analyst", nil
	}
	pick := b.Roles[0].Value
	for _, r := range b.Roles {
		if r.Primary {
			pick = r.Value
		}
	}
	pick = strings.ToLower(strings.TrimSpace(pick))
	if !slices.Contains(scimRoles, pick) {
		return "", fmt.Errorf("role %q cannot be provisioned; use admin, analyst or auditor (owner is granted in the console)", pick)
	}
	return pick, nil
}

func scimUserJSON(r *http.Request, m store.Member) map[string]any {
	return map[string]any{
		"schemas":     []string{scimUserSchema},
		"id":          m.ID.String(),
		"userName":    m.Email,
		"displayName": m.DisplayName,
		"name":        map[string]any{"formatted": m.DisplayName},
		"active":      !m.Disabled,
		"emails":      []map[string]any{{"value": m.Email, "primary": true}},
		"roles":       []map[string]any{{"value": m.Role, "primary": true}},
		"meta": map[string]any{
			"resourceType": "User",
			"location":     "/scim/v2/Users/" + m.ID.String(),
		},
	}
}

// --- discovery -----------------------------------------------------------------

func (s *Server) handleSCIMServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.scimPrincipal(w, r); !ok {
		return
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": 200},
		"changePassword": map[string]any{"supported": false},
		"sort":           map[string]any{"supported": false},
		"etag":           map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "API key",
			"description": "An API key scoped \"scim\", sent as a bearer token.",
		}},
	})
}

func (s *Server) handleSCIMResourceTypes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.scimPrincipal(w, r); !ok {
		return
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": 2, "itemsPerPage": 2, "startIndex": 1,
		"Resources": []map[string]any{{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema,
			// manager only, for escalating an incident (scim_manager.go).
			"schemaExtensions": []map[string]any{{"schema": scimEnterpriseSchema, "required": false}},
		}, {
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema,
			"schemaExtensions": []map[string]any{{"schema": scimGroupExtSchema, "required": false}},
		}},
	})
}

func (s *Server) handleSCIMSchemas(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.scimPrincipal(w, r); !ok {
		return
	}
	attr := func(name, typ string, multi bool) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": multi, "required": name == "userName",
			"mutability": "readWrite", "returned": "default", "uniqueness": "none"}
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": 3, "itemsPerPage": 3, "startIndex": 1,
		"Resources": []map[string]any{{
			"id": scimUserSchema, "name": "User", "description": "A console account",
			"attributes": []map[string]any{
				attr("userName", "string", false), attr("displayName", "string", false),
				attr("active", "boolean", false), attr("emails", "complex", true), attr("roles", "complex", true),
			},
		}, {
			"id": scimGroupSchema, "name": "Group", "description": "A group of console accounts",
			"attributes": []map[string]any{
				attr("displayName", "string", false), attr("externalId", "string", false),
				attr("members", "complex", true),
			},
		}, {
			"id": scimGroupExtSchema, "name": "GroupRoleMapping",
			"description": "Maps a group's members to a built-in role (admin, analyst, auditor; never owner) and/or a custom RBAC role",
			"attributes": []map[string]any{
				attr("role", "string", false), attr("rbacRole", "string", false),
			},
		}},
	})
}

// --- users ---------------------------------------------------------------------

func (s *Server) handleSCIMListUsers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	members, err := s.db.ListMembers(r.Context(), p.TenantID, false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if f := r.URL.Query().Get("filter"); f != "" {
		m := scimFilter.FindStringSubmatch(f)
		if m == nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidFilter", `only userName eq "..." is supported`)
			return
		}
		members = slices.DeleteFunc(members, func(x store.Member) bool { return !strings.EqualFold(x.Email, m[1]) })
	}
	total := len(members)
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if start < 1 {
		start = 1
	}
	count, err := strconv.Atoi(r.URL.Query().Get("count"))
	if err != nil || count < 0 || count > 200 {
		count = 200
	}
	page := []map[string]any{}
	for i := start - 1; i < len(members) && len(page) < count; i++ {
		page = append(page, scimUserJSON(r, members[i]))
	}
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total,
		"itemsPerPage": len(page), "startIndex": start, "Resources": page,
	})
}

func (s *Server) scimMember(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.Member, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "no such user")
		return store.Member{}, false
	}
	m, err := s.db.GetMember(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeSCIMError(w, http.StatusNotFound, "", "no such user")
		return store.Member{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Member{}, false
	}
	return m, true
}

func (s *Server) handleSCIMGetUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	if m, ok := s.scimMember(w, r, p); ok {
		writeSCIM(w, http.StatusOK, scimUserJSON(r, m))
	}
}

func (s *Server) handleSCIMCreateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	var body scimUserBody
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	managerRef, managerSent, err := scimEnterpriseManagerOf(raw)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	email := body.email()
	if email == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName (or a primary email) must be an email address")
		return
	}
	role, err := body.role()
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	// M1: an Admin pushed by the identity provider waits for a second person
	// when the workspace asks for one; until then they are an Analyst.
	wanted := role
	if role, err = s.ssoProvisionRole(r.Context(), p.TenantID, wanted); err != nil {
		s.fail(w, r, err)
		return
	}
	u, err := s.db.ProvisionUser(r.Context(), p.TenantID, email, body.displayName(), role, time.Now())
	if errors.Is(err, store.ErrUserExists) {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "a user with this userName already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if body.Active != nil && !*body.Active {
		if err := s.db.SetUserDisabled(r.Context(), p.TenantID, u.ID, true); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.auditOn(r, p, "scim.user.create", "user", u.ID.String(), map[string]any{"email": email, "role": role, "wanted_role": wanted})
	if wanted != role && (body.Active == nil || *body.Active) {
		if _, err := s.holdElevation(r.Context(), p.TenantID, elevationTarget{ID: u.ID, Email: email, Role: role},
			wanted, "scim", "scim-user", "", &p); err != nil {
			s.log.Error("could not file the approval for a SCIM user's role; they keep the lower role",
				"tenant", p.TenantID, "user", u.ID, "err", err)
		}
	}
	if managerSent {
		if err := s.applySCIMManager(r, p, u.ID, email, managerRef); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := s.applySCIMDepartment(r, p, u.ID, raw); err != nil {
		s.fail(w, r, err)
		return
	}
	m, err := s.db.GetMember(r.Context(), p.TenantID, u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeSCIM(w, http.StatusCreated, scimUserJSON(r, m))
}

// handleSCIMReplaceUser is PUT: the resource as the identity provider holds
// it. What is applied: display name, role, active.
func (s *Server) handleSCIMReplaceUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	m, ok := s.scimMember(w, r, p)
	if !ok {
		return
	}
	var body scimUserBody
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	managerRef, managerSent, err := scimEnterpriseManagerOf(raw)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	var role *string
	if len(body.Roles) > 0 {
		r2, err := body.role()
		if err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
		role = &r2
	}
	name := body.displayName()
	if managerSent {
		if err := s.applySCIMManager(r, p, m.ID, m.Email, managerRef); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := s.applySCIMDepartment(r, p, m.ID, raw); err != nil {
		s.fail(w, r, err)
		return
	}
	s.applySCIMChange(w, r, p, m, &name, role, body.Active)
}

// handleSCIMPatchUser is PATCH: Azure AD's way of saying the same thing --
// operations on active, displayName and roles, with values that may arrive
// as strings ("True").
func (s *Server) handleSCIMPatchUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	m, ok := s.scimMember(w, r, p)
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
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed request")
		return
	}
	var (
		name    *string
		role    *string
		active  *bool
		manager *string
		dept    *string
	)
	apply := func(path string, raw json.RawMessage) error {
		switch strings.ToLower(path) {
		case strings.ToLower(scimEnterpriseManager):
			ref, ok := scimManagerRef(raw)
			if !ok {
				return errors.New("manager must be an object with a value, or a string")
			}
			manager = &ref
		case strings.ToLower(scimEnterpriseDepartment):
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return errors.New("department must be a string")
			}
			dept = &v
		case strings.ToLower(scimEnterpriseSchema):
			// The extension as an object: {"manager": {...}}.
			wrapped := []byte(`{"` + scimEnterpriseSchema + `":` + string(raw) + `}`)
			ref, present, err := scimEnterpriseManagerOf(wrapped)
			if err != nil {
				return err
			}
			if present {
				manager = &ref
			}
			if v, ok := scimEnterpriseDepartmentOf(wrapped); ok {
				dept = &v
			}
		case "active":
			b, err := scimBool(raw)
			if err != nil {
				return err
			}
			active = &b
		case "displayname", "name.formatted":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return errors.New("displayName must be a string")
			}
			name = &v
		case "roles":
			var rs scimUserBody
			if err := json.Unmarshal([]byte(`{"roles":`+string(raw)+`}`), &rs); err != nil {
				return errors.New("roles must be a list")
			}
			v, err := rs.role()
			if err != nil {
				return err
			}
			role = &v
		}
		return nil // attributes this product does not hold are ignored
	}
	for _, op := range body.Operations {
		o := strings.ToLower(op.Op)
		if o == "remove" && strings.EqualFold(op.Path, scimEnterpriseManager) {
			cleared := ""
			manager = &cleared
			continue
		}
		if o != "replace" && o != "add" {
			continue
		}
		if op.Path == "" {
			// No path: the value is an object of attributes.
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "a path-less operation needs an object value")
				return
			}
			for k, v := range obj {
				if err := apply(k, v); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
					return
				}
			}
			continue
		}
		if err := apply(op.Path, op.Value); err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
	}
	if manager != nil {
		if err := s.applySCIMManager(r, p, m.ID, m.Email, *manager); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if dept != nil {
		if err := s.setSCIMDepartment(r, p, m.ID, strings.TrimSpace(*dept)); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.applySCIMChange(w, r, p, m, name, role, active)
}

func scimBool(raw json.RawMessage) (bool, error) {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, nil
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		if v, err := strconv.ParseBool(strings.ToLower(str)); err == nil {
			return v, nil
		}
	}
	return false, errors.New("active must be true or false")
}

// applySCIMChange applies a name, role and active change under the Members
// page's rules, audits it, and answers with the resource.
func (s *Server) applySCIMChange(w http.ResponseWriter, r *http.Request, p tenancy.Principal, m store.Member,
	name, role *string, active *bool) {
	ctx := r.Context()
	if m.Role == "owner" && role != nil && *role != "owner" {
		writeSCIMError(w, http.StatusBadRequest, "mutability", "an owner's role is changed in the console, by an owner")
		return
	}
	if active != nil && !*active && !m.Disabled && m.Role == "owner" {
		if n, err := s.db.CountOwners(ctx, p.TenantID); err != nil {
			s.fail(w, r, err)
			return
		} else if n <= 1 {
			writeSCIMError(w, http.StatusConflict, "", "cannot suspend the last owner")
			return
		}
	}
	// M1: Admin for someone who is not one already waits for a second person
	// when the workspace asks for one; until then they are an Analyst. An
	// existing Owner or Admin, and any lowering, is applied as sent.
	wanted := ""
	if role != nil && *role != m.Role && adminRole(*role) && !adminRole(m.Role) {
		held, err := s.ssoProvisionRole(ctx, p.TenantID, *role)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if held != *role {
			wanted, role = *role, &held
		}
	}
	if name != nil && *name != m.DisplayName {
		if err := s.db.SetUserDisplayName(ctx, p.TenantID, m.ID, *name); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if role != nil && *role != m.Role {
		if err := s.db.SetUserRole(ctx, p.TenantID, m.ID, *role); err != nil {
			s.fail(w, r, err)
			return
		}
		s.auditOn(r, p, "scim.user.role", "user", m.ID.String(), map[string]any{"email": m.Email, "from": m.Role, "to": *role})
	}
	if active != nil && *active == m.Disabled {
		action := "scim.user.reactivate"
		detail := map[string]any{"email": m.Email}
		if *active {
			if err := s.db.SetUserDisabled(ctx, p.TenantID, m.ID, false); err != nil {
				s.fail(w, r, err)
				return
			}
		} else {
			// A leaver loses access now, not when a session expires, and
			// keeps no working credential: suspension, sessions and the
			// service-account tokens they created end in ONE transaction.
			ended, revoked, err := s.db.DeprovisionUser(ctx, p.TenantID, m.ID, false, time.Now())
			if err != nil {
				s.fail(w, r, err)
				return
			}
			action = "scim.user.deactivate"
			detail["sessions_ended"], detail["tokens_revoked"] = ended, revoked
		}
		s.auditOn(r, p, action, "user", m.ID.String(), detail)
	}
	updated, err := s.db.GetMember(ctx, p.TenantID, m.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A re-activation is a change: what was held before is asked for again
	// (L-5), even if it was refused or expired while the account was off.
	reactivated := active != nil && *active && m.Disabled
	basis := "scim-user"
	if reactivated {
		basis = "scim-reactivated:" + time.Now().UTC().Format(time.RFC3339Nano)
	}
	if wanted != "" && !updated.Disabled {
		if _, err := s.holdElevation(ctx, p.TenantID, elevationTarget{ID: m.ID, Email: m.Email, Role: updated.Role},
			wanted, "scim", basis, "", &p); err != nil {
			s.log.Error("could not file the approval for a SCIM user's role; they keep the lower role",
				"tenant", p.TenantID, "user", m.ID, "err", err)
		}
	} else if reactivated && !updated.Disabled {
		// What the identity provider last asked for: an Admin-mapped group
		// the person is still in, else the role its last held push asked
		// for (refileHeldElevation files only if that was never granted).
		group, inAdminGroup, err := s.db.SCIMAdminGroupFor(ctx, p.TenantID, m.ID)
		if err != nil {
			s.log.Error("could not read a re-activated account's SCIM groups; they keep the lower role",
				"tenant", p.TenantID, "user", m.ID, "err", err)
		} else {
			want, note := "admin", fmt.Sprintf("member of group %q, re-activated", group)
			if !inAdminGroup {
				_, want, _, err = s.db.LastElevationRequest(ctx, p.TenantID, m.ID, "scim")
				note = "re-activated"
			}
			if err == nil {
				s.refileHeldElevation(ctx, store.User{ID: updated.ID, TenantID: p.TenantID, Email: updated.Email, Role: updated.Role},
					want, "scim", basis, note, &p)
			}
		}
	}
	writeSCIM(w, http.StatusOK, scimUserJSON(r, updated))
}

func (s *Server) handleSCIMDeleteUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.scimPrincipal(w, r)
	if !ok {
		return
	}
	m, ok := s.scimMember(w, r, p)
	if !ok {
		return
	}
	if m.Role == "owner" && !m.Disabled {
		if n, err := s.db.CountOwners(r.Context(), p.TenantID); err != nil {
			s.fail(w, r, err)
			return
		} else if n <= 1 {
			writeSCIMError(w, http.StatusConflict, "", "cannot remove the last owner")
			return
		}
	}
	ended, revoked, err := s.db.DeprovisionUser(r.Context(), p.TenantID, m.ID, true, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "scim.user.delete", "user", m.ID.String(), map[string]any{
		"email": m.Email, "sessions_ended": ended, "tokens_revoked": revoked})
	w.WriteHeader(http.StatusNoContent)
}
