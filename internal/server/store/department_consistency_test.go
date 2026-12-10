package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A person has one department: whichever way it is set -- the console's
// department field or SCIM (SetUserDepartment), LDAP sign-in
// (SetUserDepartmentByName), the structure editor (AssignUserTx) -- the
// organisation structure's department_id and the name on the user agree,
// and a department approver matches on the structure's name.
func TestDepartmentIsOneThingWhicheverWayItIsSet(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "dept-consistency")
	u, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "asha@dept.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	state := func() (name string, deptID *uuid.UUID, person string, matches func(string) bool) {
		t.Helper()
		if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
			var n *string
			if err := tx.QueryRow(ctx, `select department, department_id from users where id = $1`, u.ID).Scan(&n, &deptID); err != nil {
				return err
			}
			if n != nil {
				name = *n
			}
			fp, err := store.FlowPersonTx(ctx, tx, u.ID)
			person = fp.Department
			return err
		}); err != nil {
			t.Fatal(err)
		}
		matches = func(dept string) bool {
			var ids []uuid.UUID
			_ = testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
				var err error
				ids, err = store.FlowApproverUsersTx(ctx, tx, "department", dept, nil)
				return err
			})
			for _, id := range ids {
				if id == u.ID {
					return true
				}
			}
			return false
		}
		return
	}

	// The console's department field (and SCIM).
	if _, err := testDB.SetUserDepartment(ctx, tenant.ID, u.ID, "Finance", nil); err != nil {
		t.Fatal(err)
	}
	name, deptID, person, matches := state()
	if name != "Finance" || deptID == nil || person != "Finance" || !matches("finance") {
		t.Fatalf("after the department field: %q %v %q", name, deptID, person)
	}
	finance := *deptID

	// LDAP sign-in names a department the structure already has, in another case.
	if err := testDB.SetUserDepartmentByName(ctx, tenant.ID, u.ID, "FINANCE"); err != nil {
		t.Fatal(err)
	}
	if name, deptID, _, _ = state(); deptID == nil || *deptID != finance || name != "Finance" {
		t.Fatalf("LDAP made a second Finance: %q %v", name, deptID)
	}

	// The structure editor moves them to Legal.
	var legal store.OrgUnit
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if legal, err = testDB.CreateOrgUnitTx(ctx, tx, tenant.ID, store.OrgUnit{Kind: "department", Name: "Legal"}); err != nil {
			return err
		}
		return testDB.AssignUserTx(ctx, tx, u.ID, store.OrgAssignment{DepartmentID: &legal.ID})
	}); err != nil {
		t.Fatal(err)
	}
	name, _, person, matches = state()
	if name != "Legal" || person != "Legal" || !matches("Legal") || matches("Finance") {
		t.Fatalf("after the structure editor: %q %q", name, person)
	}

	// Renaming the department moves the approver match and the name.
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := testDB.UpdateOrgUnitTx(ctx, tx, legal.ID, "Legal and Compliance", "", nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	name, _, person, matches = state()
	if name != "Legal and Compliance" || person != "Legal and Compliance" || !matches("legal and compliance") || matches("Legal") {
		t.Fatalf("after the rename: %q %q", name, person)
	}

	// Deleting it leaves no stale name to match.
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := testDB.DeleteOrgUnitTx(ctx, tx, legal.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if name, deptID, _, matches = state(); name != "" || deptID != nil || matches("Legal and Compliance") {
		t.Fatalf("after the delete: %q %v", name, deptID)
	}

	// Clearing clears both.
	_, _ = testDB.SetUserDepartment(ctx, tenant.ID, u.ID, "Finance", nil)
	if err := testDB.SetUserDepartmentByName(ctx, tenant.ID, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if name, deptID, _, _ = state(); name != "" || deptID != nil {
		t.Fatalf("after clearing: %q %v", name, deptID)
	}
}
