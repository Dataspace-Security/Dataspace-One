package store_test

import (
	"context"
	"strings"
	"testing"
)

// Fuel for risk.Input.PrivilegedUser (internal/server/risk/score.go), a
// scoring factor declared since the scorer was written and never reachable
// because nothing told the server which actor held elevated rights for a
// given tenant. See internal/server/ingest/privileged_test.go for the
// matcher itself and TestPrivilegedUserReachesTheStoredScore for proof the
// factor actually fires.

func TestPrivilegedUsersDefaultsToEmpty(t *testing.T) {
	tenant := newTenant(t, "alpha")

	got, err := testDB.PrivilegedUsers(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("read default: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("default privileged users = %v, want empty", got)
	}
}

func TestPrivilegedUsersRoundTrips(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	want := []string{"priya@bank.example", "BANK\\rakesh"}
	if err := testDB.SetPrivilegedUsers(ctx, tenant.ID, want); err != nil {
		t.Fatalf("set: %v", err)
	}

	got, err := testDB.PrivilegedUsers(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("privileged users = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("privileged users = %v, want %v", got, want)
		}
	}

	// Setting an empty list clears it, not merely ignoring the call: a
	// console form that removes the last entry and saves must actually
	// empty the tenant's list.
	if err := testDB.SetPrivilegedUsers(ctx, tenant.ID, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	got, err = testDB.PrivilegedUsers(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read after clear: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("privileged users after clearing = %v, want empty", got)
	}
}

func TestSetPrivilegedUsersRejectsAnEmptyIdentifier(t *testing.T) {
	tenant := newTenant(t, "alpha")
	if err := testDB.SetPrivilegedUsers(context.Background(), tenant.ID,
		[]string{"priya@bank.example", "   "}); err == nil {
		t.Error("a blank identifier was accepted")
	}
}

func TestSetPrivilegedUsersRejectsAnOverlongIdentifier(t *testing.T) {
	tenant := newTenant(t, "alpha")
	if err := testDB.SetPrivilegedUsers(context.Background(), tenant.ID,
		[]string{strings.Repeat("a", 321)}); err == nil {
		t.Error("an identifier over 320 characters was accepted")
	}
}

func TestSetPrivilegedUsersRejectsMoreThan500(t *testing.T) {
	tenant := newTenant(t, "alpha")
	many := make([]string, 501)
	for i := range many {
		many[i] = "user" + string(rune('a'+i%26))
	}
	if err := testDB.SetPrivilegedUsers(context.Background(), tenant.ID, many); err == nil {
		t.Error("501 identifiers were accepted")
	}
}

func TestSetPrivilegedUsersMergesDuplicatesCaseInsensitively(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	if err := testDB.SetPrivilegedUsers(ctx, tenant.ID,
		[]string{"Priya@Bank.example", "priya@bank.example"}); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err := testDB.PrivilegedUsers(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("privileged users = %v, want exactly one entry after de-duplication", got)
	}
}

func TestSetPrivilegedUsersIsTenantScoped(t *testing.T) {
	tenantA := newTenant(t, "alpha")
	tenantB := newTenant(t, "beta")
	ctx := context.Background()

	if err := testDB.SetPrivilegedUsers(ctx, tenantA.ID, []string{"priya@bank.example"}); err != nil {
		t.Fatalf("set for A: %v", err)
	}

	got, err := testDB.PrivilegedUsers(ctx, tenantB.ID)
	if err != nil {
		t.Fatalf("read for B: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("tenant B's privileged users = %v, want empty -- tenant A's list leaked across tenants", got)
	}
}
