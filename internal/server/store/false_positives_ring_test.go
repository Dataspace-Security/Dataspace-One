package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestFalsePositivesByRingCountsReportsSinceTheReleaseStarted(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "fp-by-ring")
	dev, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "fp1", Hostname: "fp1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PinDeviceRing(ctx, tenant.ID, dev.ID, store.RingEarly); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, at := range []time.Time{now.Add(-48 * time.Hour), now.Add(-time.Hour)} {
		if _, err := env.DB.CreateFalsePositiveReport(ctx, tenant.ID, dev.ID, string(rune('a'+i)), nil, "", at); err != nil {
			t.Fatal(err)
		}
	}
	got, err := env.DB.FalsePositivesByRing(ctx, tenant.ID, nil, 0, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got[store.RingEarly] != 1 || len(got) != 1 {
		t.Fatalf("only the report after the release started counts, in the device's ring: %v", got)
	}
}
