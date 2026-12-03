package store_test

import (
	"context"
	"testing"
	"time"
)

func TestCheckinsKeepAChangeAndDropARepeat(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "CHECKIN-1")
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	record := func(when time.Time, agent string, bundle int64) {
		t.Helper()
		if err := testDB.RecordCheckin(ctx, tenant.ID, device.ID, when, agent, bundle); err != nil {
			t.Fatal(err)
		}
	}
	record(at, "1.2.0", 4)
	record(at.Add(20*time.Minute), "1.2.0", 4)
	record(at.Add(30*time.Minute), "1.2.0", 5)
	record(at.Add(2*time.Hour), "1.2.0", 5)

	got, err := testDB.Checkins(ctx, tenant.ID, device.ID, 48)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("check-ins = %d, want 3 (the repeat inside the hour was not stored)", len(got))
	}
	if got[0].BundleVersion != 5 || got[0].AgentVersion != "1.2.0" {
		t.Fatalf("newest = %+v", got[0])
	}

	n, err := testDB.PurgeCheckinsBefore(ctx, tenant.ID, at.Add(90*time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("purged %d, want the two rows inside the event window's cutoff", n)
	}
	left, err := testDB.Checkins(ctx, tenant.ID, device.ID, 48)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || !left[0].SeenAt.Equal(at.Add(2*time.Hour)) {
		t.Fatalf("kept = %+v", left)
	}
}
