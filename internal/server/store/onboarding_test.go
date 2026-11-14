package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The onboarding state is counts over tables other features own. What is
// worth pinning at this layer is that the counts move with those tables,
// that the event count is capped rather than full, and that dismissal is
// one user's row, invisible from another tenant.

func TestOnboardingStateFollowsTheTables(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "onboard")
	owner, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "o@x.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}

	s, err := testDB.OnboardingState(ctx, tenant.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.DevicesEnrolled != 0 || s.DevicesCheckedIn != 0 || s.BundleVersion != 0 ||
		s.Events != 0 || s.Users != 1 || s.SIEMDestinations != 0 || s.DismissedAt != nil {
		t.Errorf("fresh tenant state = %+v", s)
	}

	dev, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "lt-1", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err = testDB.OnboardingState(ctx, tenant.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.DevicesEnrolled != 1 || s.DevicesCheckedIn != 0 {
		t.Errorf("after enrol: enrolled %d, checked in %d; want 1 and 0", s.DevicesEnrolled, s.DevicesCheckedIn)
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, dev.ID, time.Now(), 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ingestAt(t, tenant, dev.ID, "ev-"+string(rune('a'+i)), 10, time.Now())
	}
	if _, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "a@x.example", Role: "analyst"}); err != nil {
		t.Fatal(err)
	}
	// A service account is not a colleague.
	if _, err := testDB.CreateServiceAccount(ctx, tenant.ID, "bot@x.example", "Bot", "analyst"); err != nil {
		t.Fatal(err)
	}

	s, err = testDB.OnboardingState(ctx, tenant.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.DevicesCheckedIn != 1 || s.DevicesMonitoring != 1 || s.Events != 3 || s.Users != 2 {
		t.Errorf("after activity: %+v", s)
	}
}

func TestDismissOnboardingIsOneUsersRow(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "dismiss-a")
	b := newTenant(t, "dismiss-b")
	ua, err := testDB.CreateUser(ctx, store.User{TenantID: a.ID, Email: "u@a.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	ub, err := testDB.CreateUser(ctx, store.User{TenantID: b.ID, Email: "u@b.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	first := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	at, err := testDB.DismissOnboarding(ctx, a.ID, ua.ID, first)
	if err != nil {
		t.Fatal(err)
	}
	if !at.Equal(first) {
		t.Errorf("dismissed at %v, want %v", at, first)
	}

	// Dismissing again keeps the first timestamp.
	again, err := testDB.DismissOnboarding(ctx, a.ID, ua.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !again.Equal(first) {
		t.Errorf("second dismiss moved the timestamp to %v", again)
	}

	s, err := testDB.OnboardingState(ctx, a.ID, ua.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.DismissedAt == nil || !s.DismissedAt.Equal(first) {
		t.Errorf("state does not carry the dismissal: %v", s.DismissedAt)
	}

	// Tenant B's user is untouched, and tenant B cannot dismiss for tenant
	// A's user: under RLS the row does not exist.
	if sb, err := testDB.OnboardingState(ctx, b.ID, ub.ID); err != nil || sb.DismissedAt != nil {
		t.Errorf("tenant B state: %+v, %v", sb, err)
	}
	if _, err := testDB.DismissOnboarding(ctx, b.ID, ua.ID, time.Now()); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("dismissing another tenant's user: err = %v, want ErrNoRows", err)
	}
	if _, err := testDB.DismissOnboarding(ctx, a.ID, uuid.New(), time.Now()); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("dismissing an unknown user: err = %v, want ErrNoRows", err)
	}
}
