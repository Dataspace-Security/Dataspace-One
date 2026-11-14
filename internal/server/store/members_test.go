package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestListMembersLeavesRemovedAccountsOutUnlessAsked(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "members-list-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	gone, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "gone@bank.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CreateServiceAccount(ctx, tenant.ID, "bot@bank.example", "CI", "analyst"); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.RemoveUser(ctx, tenant.ID, gone.ID, now); err != nil {
		t.Fatal(err)
	}

	current, err := env.DB.ListMembers(ctx, tenant.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != 1 || current[0].ID != admin.ID {
		t.Errorf("current members = %+v, want only the admin", current)
	}
	all, err := env.DB.ListMembers(ctx, tenant.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("members including removed = %d, want 2 (never the service account)", len(all))
	}
	for _, m := range all {
		if m.ID == gone.ID && (m.RemovedAt == nil || !m.Disabled) {
			t.Errorf("removed member = %+v, want disabled with removed_at set", m)
		}
		if m.IsServiceAccount {
			t.Errorf("service account %s listed as a member", m.Email)
		}
	}
	// RemoveUser twice: the second finds nothing to remove.
	if err := env.DB.RemoveUser(ctx, tenant.ID, gone.ID, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("second removal = %v, want ErrNoRows", err)
	}
}

func TestListMembersCarriesTheNewestSessionActivity(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "members-seen-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	older, _, err := env.DB.CreateSession(ctx, tenant.ID, admin.ID, "ua", "10.0.0.1", now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	newer, _, err := env.DB.CreateSession(ctx, tenant.ID, admin.ID, "ua", "10.0.0.2", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	env.DB.TouchSession(ctx, tenant.ID, older.ID, now.Add(-90*time.Minute))
	env.DB.TouchSession(ctx, tenant.ID, newer.ID, now.Add(-10*time.Minute))

	members, err := env.DB.ListMembers(ctx, tenant.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || members[0].LastSeenAt == nil {
		t.Fatalf("members = %+v, want one with last_seen_at", members)
	}
	if !members[0].LastSeenAt.Equal(now.Add(-10 * time.Minute)) {
		t.Errorf("last_seen_at = %v, want the newest touch %v", members[0].LastSeenAt, now.Add(-10*time.Minute))
	}

	// Revoking every session leaves the fact of when they were last here.
	n, err := env.DB.RevokeUserSessions(ctx, tenant.ID, admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("revoked %d sessions, want 2", n)
	}
	live, err := env.DB.ListSessions(ctx, tenant.ID, admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 0 {
		t.Errorf("%d sessions still live after RevokeUserSessions", len(live))
	}
	members, _ = env.DB.ListMembers(ctx, tenant.ID, false)
	if members[0].LastSeenAt == nil {
		t.Error("last_seen_at vanished when the sessions were revoked")
	}
	// Nothing left to revoke is not an error.
	if n, err := env.DB.RevokeUserSessions(ctx, tenant.ID, admin.ID, now); err != nil || n != 0 {
		t.Errorf("second revoke = (%d, %v), want (0, nil)", n, err)
	}
}

func TestGetMemberResolvesOnlyCurrentHumanAccounts(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "members-get-"+uuid.NewString())
	other := env.NewTenant(t, "members-get-other-"+uuid.NewString())
	ctx := context.Background()

	sa, err := env.DB.CreateServiceAccount(ctx, tenant.ID, "bot@bank.example", "CI", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.GetMember(ctx, tenant.ID, admin.ID); err != nil {
		t.Errorf("admin not resolved: %v", err)
	}
	if _, err := env.DB.GetMember(ctx, tenant.ID, sa.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("service account resolved as a member: %v", err)
	}
	if _, err := env.DB.GetMember(ctx, other.ID, admin.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("another tenant resolved the member: %v", err)
	}
	if err := env.DB.SetUserRole(ctx, tenant.ID, sa.ID, "owner"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("SetUserRole on a service account = %v, want ErrNoRows", err)
	}
	if err := env.DB.SetUserDisabled(ctx, other.ID, admin.ID, true); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("SetUserDisabled across tenants = %v, want ErrNoRows", err)
	}
	// MemberByEmail is the one lookup that sees everything, since it exists
	// to decide whether an address may be invited.
	if m, err := env.DB.MemberByEmail(ctx, tenant.ID, "BOT@bank.example"); err != nil || !m.IsServiceAccount {
		t.Errorf("MemberByEmail for a service account = (%+v, %v)", m, err)
	}
}

func TestCountOwnersCountsOnlyThoseWhoCanSignIn(t *testing.T) {
	env := storetest.Start(t)
	tenant, _ := seedInviter(t, env, "members-owners-"+uuid.NewString())
	ctx := context.Background()

	var owners []store.User
	for _, email := range []string{"o1@bank.example", "o2@bank.example", "o3@bank.example"} {
		u, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: email, Role: "owner"})
		if err != nil {
			t.Fatal(err)
		}
		owners = append(owners, u)
	}
	if _, err := env.DB.CreateServiceAccount(ctx, tenant.ID, "bot@bank.example", "CI", "owner"); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.DB.CountOwners(ctx, tenant.ID); n != 3 {
		t.Errorf("owners = %d, want 3 (a service account is not one)", n)
	}
	if err := env.DB.SetUserDisabled(ctx, tenant.ID, owners[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.RemoveUser(ctx, tenant.ID, owners[1].ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.DB.CountOwners(ctx, tenant.ID); n != 1 {
		t.Errorf("owners after a suspension and a removal = %d, want 1", n)
	}
	if err := env.DB.SetUserDisabled(ctx, tenant.ID, owners[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.DB.CountOwners(ctx, tenant.ID); n != 2 {
		t.Errorf("owners after reinstatement = %d, want 2", n)
	}
}
