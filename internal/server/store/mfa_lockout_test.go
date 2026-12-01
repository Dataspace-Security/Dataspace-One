package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestMFALockoutGrowsApartFromPassword(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "mfa-lock")
	user, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "lock@mfa.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	var last *store.AccountLockout
	for i := 0; i < 5; i++ {
		last, err = testDB.RecordFailedMFA(ctx, tenant.ID, user.ID)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if last.FailedCount != 5 {
		t.Fatalf("failed count %d, want 5", last.FailedCount)
	}
	locked, until, err := testDB.IsMFALocked(ctx, tenant.ID, user.ID)
	if err != nil || !locked {
		t.Fatalf("locked=%v until=%s err=%v", locked, until, err)
	}
	if until.Before(time.Now().Add(30 * time.Second)) {
		t.Fatalf("first MFA lock is %s, want about a minute", until)
	}
	pwLocked, _, err := testDB.IsLockedOut(ctx, tenant.ID, user.ID)
	if err != nil || pwLocked {
		t.Fatalf("password lockout=%v err=%v; MFA failures must not lock the password", pwLocked, err)
	}
	if err := testDB.ClearMFALockout(ctx, tenant.ID, user.ID); err != nil {
		t.Fatalf("clear: %v", err)
	}
	locked, _, err = testDB.IsMFALocked(ctx, tenant.ID, user.ID)
	if err != nil || locked {
		t.Fatalf("after clear locked=%v err=%v", locked, err)
	}
}
