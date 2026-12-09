package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The SCIM enterprise extension's manager (RFC 7643 section 4.3), which is
// how "Escalate to manager" on an incident knows whom to email. Entra ID and
// Okta both send it when the manager attribute is mapped: a complex value
// whose "value" is the manager's id in this service provider, or -- in a
// PATCH -- sometimes the bare id as a string. See store.ResolveManagerRef
// for how an id or an address becomes the address that is stored.

const (
	scimEnterpriseSchema  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimEnterpriseManager = scimEnterpriseSchema + ":manager"
)

// scimManagerRef reads a manager value in either shape: {"value": "..."} or
// "...". ok is false when the JSON is neither.
func scimManagerRef(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s), true
	}
	var obj struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.Value), true
	}
	return "", false
}

// scimEnterpriseManagerOf reads the manager from a full User resource (POST,
// PUT). present is false when the body does not carry the enterprise
// extension at all, which leaves the stored manager alone: an identity
// provider that never maps the attribute must not clear it on every sync.
func scimEnterpriseManagerOf(body []byte) (ref string, present bool, err error) {
	var outer map[string]json.RawMessage
	if json.Unmarshal(body, &outer) != nil {
		return "", false, nil
	}
	ext, ok := outer[scimEnterpriseSchema]
	if !ok {
		return "", false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(ext, &fields); err != nil {
		return "", false, errors.New("the enterprise extension must be an object")
	}
	ref, ok = scimManagerRef(fields["manager"])
	if !ok {
		return "", false, errors.New("manager must be an object with a value, or a string")
	}
	return ref, true, nil
}

// applySCIMManager resolves and stores a manager reference for an account;
// "" clears it. Audited only when the stored address changes: identity
// providers re-send every attribute on every sync.
func (s *Server) applySCIMManager(r *http.Request, p tenancy.Principal, userID uuid.UUID, email, ref string) error {
	manager, err := s.db.ResolveManagerRef(r.Context(), p.TenantID, ref)
	if err != nil {
		return err
	}
	if strings.EqualFold(manager, email) {
		manager = "" // nobody manages themselves
	}
	changed, err := s.db.SetUserManager(r.Context(), p.TenantID, userID, manager)
	if err != nil || !changed {
		return err
	}
	s.auditOn(r, p, "scim.user.manager", "user", userID.String(), map[string]any{
		"email": email, "manager": manager, "resolved": ref == "" || manager != "",
	})
	return nil
}

// scimEnterpriseDepartmentOf reads the enterprise extension's department
// from a full User resource. present is false when the extension, or the
// attribute in it, is absent: an identity provider that does not map the
// attribute must not clear a department an administrator set.
func scimEnterpriseDepartmentOf(body []byte) (dept string, present bool) {
	var outer map[string]json.RawMessage
	if json.Unmarshal(body, &outer) != nil {
		return "", false
	}
	ext, ok := outer[scimEnterpriseSchema]
	if !ok {
		return "", false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(ext, &fields) != nil {
		return "", false
	}
	raw, ok := fields["department"]
	if !ok {
		return "", false
	}
	if string(raw) == "null" {
		return "", true
	}
	if json.Unmarshal(raw, &dept) != nil {
		return "", false
	}
	dept = strings.TrimSpace(dept)
	if len(dept) > 200 {
		dept = dept[:200]
	}
	return dept, true
}

// applySCIMDepartment stores the department an identity provider sent, which
// department-based approvers (PRD 17) match. Audited only when it changes.
func (s *Server) applySCIMDepartment(r *http.Request, p tenancy.Principal, userID uuid.UUID, body []byte) error {
	dept, present := scimEnterpriseDepartmentOf(body)
	if !present {
		return nil
	}
	return s.setSCIMDepartment(r, p, userID, dept)
}

// setSCIMDepartment stores a department name an identity provider sent, by a
// full resource (applySCIMDepartment) or a PATCH.
func (s *Server) setSCIMDepartment(r *http.Request, p tenancy.Principal, userID uuid.UUID, dept string) error {
	uid := p.UserID
	if _, err := s.db.SetUserDepartment(r.Context(), p.TenantID, userID, dept, &store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: "scim.user.department",
		TargetType: "user", TargetID: userID.String(),
		Detail: mustMarshal(map[string]any{"department": dept}),
	}); err != nil {
		return err
	}
	// The same name also places the person in the organisation structure
	// (PRD 15), finding or creating the department. Best effort: the
	// person exists and can sign in either way.
	if dept != "" {
		if err := s.db.SetUserDepartmentByName(r.Context(), p.TenantID, userID, dept); err != nil {
			s.log.Warn("scim: could not place the person in a department", "err", err, "tenant", p.TenantID)
		}
	}
	return nil
}
