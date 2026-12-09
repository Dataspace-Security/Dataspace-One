package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tenant structure (PRD 15, 0533): business units, departments and
// locations, assignable to devices and people, and usable as filters on the
// device and incident lists (?business_unit_id=, ?department_id=,
// ?location_id=) -- which is what lets a report or a review be scoped to
// "Finance in Mumbai".
//
//	GET    /api/v1/org-units                 every unit with its counts (any member: the lists filter by them)
//	POST   /api/v1/org-units                 {kind, name, code, parent_id}            (owner, admin)
//	PUT    /api/v1/org-units/{id}            {name, code, parent_id}                  (owner, admin)
//	DELETE /api/v1/org-units/{id}            its devices and people become unassigned (owner, admin)
//	POST   /api/v1/org-units/assign-devices  {device_ids, business_unit_id, department_id, location_id}
//	PUT    /api/v1/users/{id}/org            {business_unit_id, department_id, location_id}
//
// A department named by the identity provider (SCIM's enterprise extension,
// the LDAP department attribute) is found or created by name and set on the
// person at each provisioning push or sign-in.

type orgUnitBody struct {
	Kind     string     `json:"kind"`
	Name     string     `json:"name"`
	Code     string     `json:"code"`
	ParentID *uuid.UUID `json:"parent_id"`
}

func (s *Server) orgError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrOrgUnitNotFound):
		writeError(w, r, http.StatusNotFound, "no such business unit, department or location")
	case errors.Is(err, store.ErrOrgUnitExists):
		writeError(w, r, http.StatusConflict, "there is already one of that kind with that name")
	case errors.Is(err, store.ErrOrgUnitKind):
		writeError(w, r, http.StatusBadRequest, "that unit is not of the kind this field takes")
	case err != nil && strings.HasPrefix(err.Error(), "store: "):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) handleListOrgUnits(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "" && !store.OrgKind(kind) {
		writeError(w, r, http.StatusBadRequest, "kind must be business_unit, department or location")
		return
	}
	units, err := s.db.ListOrgUnits(r.Context(), p.TenantID, kind)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"units": units}
	if p.IsAdmin() {
		people, err := s.db.OrgAssignmentsOfUsers(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out["people"] = people
	}
	writeJSON(w, r, http.StatusOK, out)
}

func validOrgName(b orgUnitBody) string {
	name := strings.TrimSpace(b.Name)
	switch {
	case name == "":
		return "a name is required"
	case len([]rune(name)) > 120:
		return "the name is longer than 120 characters"
	case len([]rune(strings.TrimSpace(b.Code))) > 40:
		return "the code is longer than 40 characters"
	}
	return ""
}

func (s *Server) handleCreateOrgUnit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var b orgUnitBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !store.OrgKind(b.Kind) {
		writeError(w, r, http.StatusBadRequest, "kind must be business_unit, department or location")
		return
	}
	if msg := validOrgName(b); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	var o store.OrgUnit
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		o, err = s.db.CreateOrgUnitTx(ctx, tx, p.TenantID, store.OrgUnit{Kind: b.Kind, Name: b.Name, Code: b.Code, ParentID: b.ParentID})
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "org_unit.create", "org_unit", o.ID.String(), map[string]any{
			"kind": o.Kind, "name": o.Name, "code": o.Code,
		})
	})
	if err != nil {
		s.orgError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, o)
}

func (s *Server) handleUpdateOrgUnit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	var b orgUnitBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if msg := validOrgName(b); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	var o store.OrgUnit
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if o, err = s.db.UpdateOrgUnitTx(ctx, tx, id, b.Name, b.Code, b.ParentID); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "org_unit.update", "org_unit", id.String(), map[string]any{
			"kind": o.Kind, "name": o.Name, "code": o.Code,
		})
	})
	if err != nil {
		s.orgError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, o)
}

func (s *Server) handleDeleteOrgUnit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		o, err := s.db.DeleteOrgUnitTx(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "org_unit.delete", "org_unit", id.String(), map[string]any{
			"kind": o.Kind, "name": o.Name,
		})
	})
	if err != nil {
		s.orgError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type assignDevicesBody struct {
	DeviceIDs []uuid.UUID `json:"device_ids"`
	store.OrgAssignment
}

func (s *Server) handleAssignDevicesOrg(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var b assignDevicesBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(b.DeviceIDs) == 0 || len(b.DeviceIDs) > 5000 {
		writeError(w, r, http.StatusBadRequest, "name between 1 and 5000 devices")
		return
	}
	var n int
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if n, err = s.db.AssignDevicesTx(ctx, tx, b.DeviceIDs, b.OrgAssignment); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "org_unit.assign_devices", "org_unit", "", map[string]any{
			"devices": n, "business_unit_id": b.BusinessUnitID, "department_id": b.DepartmentID,
			"location_id": b.LocationID,
		})
	})
	if err != nil {
		s.orgError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"updated": n})
}

func (s *Server) handleAssignUserOrg(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return
	}
	var b store.OrgAssignment
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.AssignUserTx(ctx, tx, id, b); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "org_unit.assign_user", "user", id.String(), map[string]any{
			"business_unit_id": b.BusinessUnitID, "department_id": b.DepartmentID, "location_id": b.LocationID,
		})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such member")
		return
	}
	if err != nil {
		s.orgError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

// orgFilter reads ?business_unit_id=&department_id=&location_id= from a
// list request. ok is false when it has answered 400.
func orgFilter(w http.ResponseWriter, r *http.Request) (store.OrgAssignment, bool) {
	var f store.OrgAssignment
	for name, dst := range map[string]**uuid.UUID{
		"business_unit_id": &f.BusinessUnitID, "department_id": &f.DepartmentID, "location_id": &f.LocationID,
	} {
		v := r.URL.Query().Get(name)
		if v == "" {
			continue
		}
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed "+name)
			return f, false
		}
		*dst = &id
	}
	return f, true
}

func sameUnit(want, have *uuid.UUID) bool {
	return want == nil || (have != nil && *have == *want)
}

// filterDevicesByOrg keeps the devices in every named unit.
func filterDevicesByOrg(devices []store.Device, f store.OrgAssignment) []store.Device {
	if f.BusinessUnitID == nil && f.DepartmentID == nil && f.LocationID == nil {
		return devices
	}
	out := make([]store.Device, 0, len(devices))
	for _, d := range devices {
		if sameUnit(f.BusinessUnitID, d.BusinessUnitID) && sameUnit(f.DepartmentID, d.DepartmentID) &&
			sameUnit(f.LocationID, d.LocationID) {
			out = append(out, d)
		}
	}
	return out
}

// scimEnterpriseDepartment is the enterprise extension's department path.
const scimEnterpriseDepartment = scimEnterpriseSchema + ":department"

// scimEnterpriseDepartmentOf reads the department from a User resource's
// enterprise extension; ok is false when the resource does not name one
// (absent is "leave it", not "clear it").
func scimEnterpriseDepartmentOf(body []byte) (string, bool) {
	var outer map[string]json.RawMessage
	if json.Unmarshal(body, &outer) != nil {
		return "", false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(outer[scimEnterpriseSchema], &fields) != nil {
		return "", false
	}
	raw, ok := fields["department"]
	if !ok {
		return "", false
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return "", false
	}
	return v, true
}

// applySCIMDepartment sets the department the identity provider named.
// Best effort: a department that could not be set does not fail the
// provisioning push (the person exists and can sign in), and is logged.
func (s *Server) applySCIMDepartment(r *http.Request, p tenancy.Principal, userID uuid.UUID, dept string) {
	if err := s.db.SetUserDepartmentByName(r.Context(), p.TenantID, userID, dept); err != nil {
		s.log.Warn("scim: could not set the department", "err", err, "tenant", p.TenantID)
	}
}
