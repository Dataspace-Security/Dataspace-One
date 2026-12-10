package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Tenant structure (0533): business units, departments and locations, and
// which of each a device or a person belongs to.

// Org unit kinds.
const (
	OrgBusinessUnit = "business_unit"
	OrgDepartment   = "department"
	OrgLocation     = "location"
)

// OrgKind reports whether k is a kind 0533 accepts.
func OrgKind(k string) bool {
	return k == OrgBusinessUnit || k == OrgDepartment || k == OrgLocation
}

// Errors the API maps to statuses.
var (
	ErrOrgUnitNotFound = errors.New("store: no such business unit, department or location")
	ErrOrgUnitExists   = errors.New("store: one of that kind already has that name")
	ErrOrgUnitKind     = errors.New("store: that unit is not of the kind this field takes")
)

// OrgUnit is one unit, with how many devices and people sit in it.
type OrgUnit struct {
	ID        uuid.UUID  `json:"id"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Code      string     `json:"code"`
	ParentID  *uuid.UUID `json:"parent_id,omitempty"`
	Source    string     `json:"source"`
	Devices   int        `json:"devices"`
	People    int        `json:"people"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// OrgAssignment is a device's or person's place in the structure; a nil
// field is "not assigned".
type OrgAssignment struct {
	BusinessUnitID *uuid.UUID `json:"business_unit_id"`
	DepartmentID   *uuid.UUID `json:"department_id"`
	LocationID     *uuid.UUID `json:"location_id"`
}

func orgErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return ErrOrgUnitExists
		case "23503":
			return ErrOrgUnitNotFound
		}
	}
	return err
}

// ListOrgUnits is every unit, kind then name; kind narrows to one kind.
func (db *DB) ListOrgUnits(ctx context.Context, tenantID uuid.UUID, kind string) ([]OrgUnit, error) {
	out := []OrgUnit{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select o.id, o.kind, o.name, o.code, o.parent_id, o.source, o.created_at, o.updated_at,
			       (select count(*) from devices d where d.retired_at is null and
			            (d.business_unit_id = o.id or d.department_id = o.id or d.location_id = o.id)),
			       (select count(*) from users u where not u.disabled and
			            (u.business_unit_id = o.id or u.department_id = o.id or u.location_id = o.id))
			from org_units o
			where ($1 = '' or o.kind = $1)
			order by o.kind, lower(o.name)`, kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o OrgUnit
			if err := rows.Scan(&o.ID, &o.Kind, &o.Name, &o.Code, &o.ParentID, &o.Source,
				&o.CreatedAt, &o.UpdatedAt, &o.Devices, &o.People); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	return out, err
}

// checkParentTx refuses a parent that is not a business unit.
func checkParentTx(ctx context.Context, tx pgx.Tx, kind string, parent *uuid.UUID) error {
	if parent == nil {
		return nil
	}
	if kind != OrgDepartment {
		return errors.New("store: only a department sits under a business unit")
	}
	var pk string
	if err := tx.QueryRow(ctx, `select kind from org_units where id = $1`, *parent).Scan(&pk); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrgUnitNotFound
		}
		return err
	}
	if pk != OrgBusinessUnit {
		return errors.New("store: a department's parent must be a business unit")
	}
	return nil
}

// CreateOrgUnitTx adds a unit.
func (db *DB) CreateOrgUnitTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, o OrgUnit) (OrgUnit, error) {
	if !OrgKind(o.Kind) {
		return OrgUnit{}, fmt.Errorf("store: unknown kind %q", o.Kind)
	}
	if err := checkParentTx(ctx, tx, o.Kind, o.ParentID); err != nil {
		return OrgUnit{}, err
	}
	o.ID = NewID()
	if o.Source == "" {
		o.Source = "console"
	}
	err := tx.QueryRow(ctx, `
		insert into org_units (tenant_id, id, kind, name, code, parent_id, source)
		values ($1, $2, $3, $4, $5, $6, $7) returning created_at, updated_at`,
		tenantID, o.ID, o.Kind, strings.TrimSpace(o.Name), strings.TrimSpace(o.Code), o.ParentID, o.Source,
	).Scan(&o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return OrgUnit{}, orgErr(err)
	}
	o.Name, o.Code = strings.TrimSpace(o.Name), strings.TrimSpace(o.Code)
	return o, nil
}

// UpdateOrgUnitTx renames a unit, recodes it or moves a department.
func (db *DB) UpdateOrgUnitTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, name, code string, parent *uuid.UUID) (OrgUnit, error) {
	var o OrgUnit
	if err := tx.QueryRow(ctx, `select kind from org_units where id = $1`, id).Scan(&o.Kind); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OrgUnit{}, ErrOrgUnitNotFound
		}
		return OrgUnit{}, err
	}
	if err := checkParentTx(ctx, tx, o.Kind, parent); err != nil {
		return OrgUnit{}, err
	}
	err := tx.QueryRow(ctx, `
		update org_units set name = $2, code = $3, parent_id = $4, updated_at = now()
		where id = $1
		returning id, kind, name, code, parent_id, source, created_at, updated_at`,
		id, strings.TrimSpace(name), strings.TrimSpace(code), parent,
	).Scan(&o.ID, &o.Kind, &o.Name, &o.Code, &o.ParentID, &o.Source, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return OrgUnit{}, orgErr(err)
	}
	if o.Kind == "department" {
		// The department's members carry its name too (users.department,
		// which older readers and exports use); a rename moves it.
		if _, err := tx.Exec(ctx, `update users set department = $2 where department_id = $1`, id, o.Name); err != nil {
			return OrgUnit{}, err
		}
	}
	return o, nil
}

// DeleteOrgUnitTx removes a unit; devices and people in it become
// unassigned (the foreign keys set null). Returns the deleted unit.
func (db *DB) DeleteOrgUnitTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (OrgUnit, error) {
	var o OrgUnit
	// The department's name leaves its members with it: department_id is
	// set null by the foreign key, and a stale name left behind would still
	// match a department approver (FlowApproverUsersTx's fallback).
	if _, err := tx.Exec(ctx, `update users set department = null where department_id = $1`, id); err != nil {
		return OrgUnit{}, err
	}
	err := tx.QueryRow(ctx, `delete from org_units where id = $1 returning id, kind, name, code`, id).
		Scan(&o.ID, &o.Kind, &o.Name, &o.Code)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgUnit{}, ErrOrgUnitNotFound
	}
	return o, err
}

// checkAssignmentTx makes sure each id names a unit of the right kind.
func checkAssignmentTx(ctx context.Context, tx pgx.Tx, a OrgAssignment) error {
	for kind, id := range map[string]*uuid.UUID{
		OrgBusinessUnit: a.BusinessUnitID, OrgDepartment: a.DepartmentID, OrgLocation: a.LocationID,
	} {
		if id == nil {
			continue
		}
		var k string
		if err := tx.QueryRow(ctx, `select kind from org_units where id = $1`, *id).Scan(&k); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrOrgUnitNotFound
			}
			return err
		}
		if k != kind {
			return ErrOrgUnitKind
		}
	}
	return nil
}

// AssignDevicesTx puts devices in the structure. Every device must exist.
func (db *DB) AssignDevicesTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, a OrgAssignment) (int, error) {
	if err := checkAssignmentTx(ctx, tx, a); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `
		update devices set business_unit_id = $2, department_id = $3, location_id = $4
		where id = any($1)`, ids, a.BusinessUnitID, a.DepartmentID, a.LocationID)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// AssignUserTx puts a person in the structure.
func (db *DB) AssignUserTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, a OrgAssignment) error {
	if err := checkAssignmentTx(ctx, tx, a); err != nil {
		return err
	}
	// users.department (the name, 0520) follows department_id, so the
	// console's structure editor, SCIM, LDAP and the department field all
	// leave a person with one department, not two that disagree.
	tag, err := tx.Exec(ctx, `
		update users set business_unit_id = $2, department_id = $3, location_id = $4,
			department = (select name from org_units where id = $3)
		where id = $1`, userID, a.BusinessUnitID, a.DepartmentID, a.LocationID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// OrgAssignmentsOfUsers is each listed person's assignment.
func (db *DB) OrgAssignmentsOfUsers(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]OrgAssignment, error) {
	out := map[uuid.UUID]OrgAssignment{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, business_unit_id, department_id, location_id from users
			where business_unit_id is not null or department_id is not null or location_id is not null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var a OrgAssignment
			if err := rows.Scan(&id, &a.BusinessUnitID, &a.DepartmentID, &a.LocationID); err != nil {
				return err
			}
			out[id] = a
		}
		return rows.Err()
	})
	return out, err
}

// departmentIDByNameTx finds the department of that name (any case),
// creating it with source 'directory' when the workspace has none yet.
func departmentIDByNameTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, name string) (uuid.UUID, string, error) {
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 120 {
		name = string([]rune(name)[:120])
	}
	var id uuid.UUID
	var got string
	err := tx.QueryRow(ctx, `
		select id, name from org_units where kind = 'department' and lower(name) = lower($1)`, name).Scan(&id, &got)
	if errors.Is(err, pgx.ErrNoRows) {
		id = NewID()
		_, err = tx.Exec(ctx, `
			insert into org_units (tenant_id, id, kind, name, source)
			values ($1, $2, 'department', $3, 'directory')
			on conflict do nothing`, tenantID, id, name)
		if err == nil {
			err = tx.QueryRow(ctx, `
				select id, name from org_units where kind = 'department' and lower(name) = lower($1)`, name).Scan(&id, &got)
		}
	}
	return id, got, err
}

// SetUserDepartmentByName is the directory's word on a person's department
// (SCIM's enterprise extension, the LDAP department attribute): the
// department of that name, created if the workspace has none yet (source
// 'directory'), becomes theirs -- both the organisation structure's
// department_id and the name approvals have matched on (users.department),
// so a department approver and the structure page agree. An empty name
// clears both. The business unit and location are left alone -- the
// directory does not name those.
func (db *DB) SetUserDepartmentByName(ctx context.Context, tenantID, userID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := setUserDepartmentTx(ctx, tx, tenantID, userID, name)
		return err
	})
}

// setUserDepartmentTx gives a person the department of that name (found or
// created) in both columns, or clears both for "". It reports whether
// anything changed; pgx.ErrNoRows when there is no such user.
func setUserDepartmentTx(ctx context.Context, tx pgx.Tx, tenantID, userID uuid.UUID, name string) (bool, error) {
	name = strings.TrimSpace(name)
	var deptID *uuid.UUID
	if name != "" {
		id, canonical, err := departmentIDByNameTx(ctx, tx, tenantID, name)
		if err != nil {
			return false, err
		}
		deptID, name = &id, canonical
	}
	tag, err := tx.Exec(ctx, `
		update users set department = nullif($2, ''), department_id = $3
		where id = $1 and (coalesce(department, '') <> $2 or department_id is distinct from $3)`, userID, name, deptID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	var exists bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from users where id = $1)`, userID).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, pgx.ErrNoRows
	}
	return false, nil
}
