package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestCustomRolesAddPermissionsAndDeletingOneRemovesThem(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "rbac-roles-"+uuid.NewString())
	ctx := context.Background()
	analyst, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "a@rbac.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.DB.CreateRBACRole(ctx, store.RBACRole{
		TenantID: tenant.ID, Name: "patch-approver", Permissions: []string{"patch.approve"}, CreatedBy: &admin.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CreateRBACRole(ctx, store.RBACRole{
		TenantID: tenant.ID, Name: "patch-approver", Permissions: []string{"patch.approve"},
	}); !errors.Is(err, store.ErrRBACRoleExists) {
		t.Errorf("duplicate role = %v, want ErrRBACRoleExists", err)
	}
	// A built-in name is refused by the table's check constraint.
	if _, err := env.DB.CreateRBACRole(ctx, store.RBACRole{TenantID: tenant.ID, Name: "admin"}); err == nil {
		t.Error("a role named admin was created")
	}

	perms, err := env.DB.UserCustomPermissions(ctx, tenant.ID, analyst.ID)
	if err != nil || len(perms) != 0 {
		t.Fatalf("before assignment = (%v, %v), want none", perms, err)
	}
	if err := env.DB.SetUserRBACRoles(ctx, tenant.ID, analyst.ID, []string{"patch-approver"}, &admin.ID); err != nil {
		t.Fatal(err)
	}
	perms, _ = env.DB.UserCustomPermissions(ctx, tenant.ID, analyst.ID)
	if !slices.Equal(perms, []string{"patch.approve"}) {
		t.Errorf("after assignment = %v", perms)
	}
	if err := env.DB.SetUserRBACRoles(ctx, tenant.ID, analyst.ID, []string{"nope"}, nil); !errors.Is(err, store.ErrRBACRoleUnknown) {
		t.Errorf("assigning an undefined role = %v, want ErrRBACRoleUnknown", err)
	}
	// The failed replace changed nothing.
	if perms, _ = env.DB.UserCustomPermissions(ctx, tenant.ID, analyst.ID); len(perms) != 1 {
		t.Errorf("a refused assignment altered the user's permissions: %v", perms)
	}

	// Deleting the role takes its permissions with it, immediately.
	if err := env.DB.DeleteRBACRole(ctx, tenant.ID, "patch-approver"); err != nil {
		t.Fatal(err)
	}
	if perms, _ = env.DB.UserCustomPermissions(ctx, tenant.ID, analyst.ID); len(perms) != 0 {
		t.Errorf("permissions survive the role: %v", perms)
	}
	if err := env.DB.DeleteRBACRole(ctx, tenant.ID, "patch-approver"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("second delete = %v, want ErrNoRows", err)
	}
}

func TestRBACRolesAreInvisibleToOtherTenants(t *testing.T) {
	env := storetest.Start(t)
	tenant, _ := seedInviter(t, env, "rbac-iso-a-"+uuid.NewString())
	other, otherAdmin := seedInviter(t, env, "rbac-iso-b-"+uuid.NewString())
	ctx := context.Background()
	if _, err := env.DB.CreateRBACRole(ctx, store.RBACRole{TenantID: tenant.ID, Name: "reader", Permissions: []string{"export.read"}}); err != nil {
		t.Fatal(err)
	}
	if roles, _ := env.DB.ListRBACRoles(ctx, other.ID); len(roles) != 0 {
		t.Errorf("tenant B sees %d of tenant A's roles", len(roles))
	}
	if err := env.DB.SetUserRBACRoles(ctx, other.ID, otherAdmin.ID, []string{"reader"}, nil); !errors.Is(err, store.ErrRBACRoleUnknown) {
		t.Errorf("assigning another tenant's role = %v, want ErrRBACRoleUnknown", err)
	}
}

func TestGroupMembershipSetsTheHighestRankingRoleAndNeverTouchesOwners(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "scim-groups-"+uuid.NewString())
	ctx := context.Background()
	mk := func(email, role string) store.User {
		u, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: email, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	member, owner := mk("m@g.example", "analyst"), mk("o@g.example", "owner")
	str := func(s string) *string { return &s }

	auditors, err := env.DB.CreateSCIMGroup(ctx, store.SCIMGroup{
		TenantID: tenant.ID, DisplayName: "Auditors", Role: str("auditor"), Members: []uuid.UUID{member.ID, owner.ID}})
	if err != nil {
		t.Fatal(err)
	}
	role := func(id uuid.UUID) string {
		m, err := env.DB.GetMember(ctx, tenant.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		return m.Role
	}
	if got := role(member.ID); got != "auditor" {
		t.Errorf("member role = %q, want auditor", got)
	}
	if got := role(owner.ID); got != "owner" {
		t.Errorf("owner role = %q, want owner: groups never touch an owner", got)
	}

	admins, err := env.DB.CreateSCIMGroup(ctx, store.SCIMGroup{
		TenantID: tenant.ID, DisplayName: "admins", Role: str("admin"), Members: []uuid.UUID{member.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if got := role(member.ID); got != "admin" {
		t.Errorf("in auditor+admin groups, role = %q, want admin", got)
	}
	if _, err := env.DB.CreateSCIMGroup(ctx, store.SCIMGroup{TenantID: tenant.ID, DisplayName: "ADMINS"}); !errors.Is(err, store.ErrSCIMGroupExists) {
		t.Errorf("duplicate display name = %v, want ErrSCIMGroupExists", err)
	}

	// Leaving the admin group falls back to the next-highest.
	if _, _, err := env.DB.UpdateSCIMGroup(ctx, tenant.ID, admins.ID, store.SCIMGroupChange{Remove: []uuid.UUID{member.ID}}); err != nil {
		t.Fatal(err)
	}
	if got := role(member.ID); got != "auditor" {
		t.Errorf("after leaving admins, role = %q, want auditor", got)
	}
	// Leaving the last role-carrying group changes nothing.
	if _, err := env.DB.RemoveSCIMGroup(ctx, tenant.ID, auditors.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := role(member.ID); got != "auditor" {
		t.Errorf("with no role-carrying group, role = %q, want it left alone", got)
	}
	// Unknown members are refused.
	if _, _, err := env.DB.UpdateSCIMGroup(ctx, tenant.ID, admins.ID, store.SCIMGroupChange{Add: []uuid.UUID{uuid.New()}}); !errors.Is(err, store.ErrSCIMMemberUnknown) {
		t.Errorf("unknown member = %v, want ErrSCIMMemberUnknown", err)
	}
	// The role column refuses owner outright.
	if _, err := env.DB.CreateSCIMGroup(ctx, store.SCIMGroup{TenantID: tenant.ID, DisplayName: "bosses", Role: str("owner")}); err == nil {
		t.Error("a group mapped to owner was created")
	}
}

func TestDeprovisionUserEndsSessionsAndCreatedTokensTogether(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "deprov-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if _, _, err := env.DB.CreateSession(ctx, tenant.ID, admin.ID, "ua", "10.0.0.1", now); err != nil {
		t.Fatal(err)
	}
	sa, err := env.DB.CreateServiceAccount(ctx, tenant.ID, "ci-"+uuid.NewString()+"@api-keys.invalid", "ci", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	mine, err := env.DB.CreateServiceAccountToken(ctx, tenant.ID, sa.ID, codeHash("one"), "one", now.Add(time.Hour), &admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	other, err := env.DB.CreateServiceAccountToken(ctx, tenant.ID, sa.ID, codeHash("two"), "two", now.Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}

	sessions, tokens, err := env.DB.DeprovisionUser(ctx, tenant.ID, admin.ID, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if sessions != 1 || tokens != 1 {
		t.Errorf("deprovision ended (%d sessions, %d tokens), want (1, 1)", sessions, tokens)
	}
	toks, err := env.DB.ListServiceAccountTokens(ctx, tenant.ID, sa.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range toks {
		switch tk.ID {
		case mine.ID:
			if tk.RevokedAt == nil {
				t.Error("the token the user created is still live")
			}
		case other.ID:
			if tk.RevokedAt != nil {
				t.Error("a token someone else created was revoked")
			}
		}
	}
	// The row is suspended, not removed; deprovisioning again finds nothing new.
	if _, err := env.DB.GetMember(ctx, tenant.ID, admin.ID); err != nil {
		t.Errorf("a suspended member should still resolve: %v", err)
	}
	if s, k, err := env.DB.DeprovisionUser(ctx, tenant.ID, admin.ID, true, now); err != nil || s != 0 || k != 0 {
		t.Errorf("second deprovision (remove) = (%d, %d, %v), want (0, 0, nil)", s, k, err)
	}
	if _, err := env.DB.GetMember(ctx, tenant.ID, admin.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("a removed member resolves: %v", err)
	}
	if _, _, err := env.DB.DeprovisionUser(ctx, tenant.ID, uuid.New(), false, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("unknown user = %v, want ErrNoRows", err)
	}
}
