package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// A tenant detector one build cannot run is reported per device, and the
// console's "Rejected on N devices" line is the grouping of those reports.

func TestCustomDetectorDropsCountDevicesAndClearWhenFixed(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	other := newTenant(t, "beta")

	a := enrollTestDevice(t, tenant, "DROP-A")
	b := enrollTestDevice(t, tenant, "DROP-B")
	c := enrollTestDevice(t, tenant, "CLEAN-C")
	foreign := enrollTestDevice(t, other, "DROP-X")

	now := time.Now().UTC().Truncate(time.Second)
	beat := func(tenantID store.Tenant, id store.Device, at time.Time, rejected map[string]string) {
		t.Helper()
		if err := testDB.Heartbeat(ctx, tenantID.ID, id.ID, at, 1,
			store.DeviceHealth{CustomRejected: rejected}); err != nil {
			t.Fatalf("heartbeat: %v", err)
		}
	}
	beat(tenant, a, now.Add(-time.Minute), map[string]string{"custom_falcon": "old reason"})
	beat(tenant, b, now, map[string]string{"custom_falcon": "new reason", "custom_heron": "bad regex"})
	beat(tenant, c, now, map[string]string{})
	beat(other, foreign, now, map[string]string{"custom_falcon": "other tenant"})

	drops, err := testDB.CustomDetectorDrops(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.CustomDetectorDrop{}
	for _, d := range drops {
		got[d.DetectorID] = d
	}
	if len(got) != 2 {
		t.Fatalf("drops %+v, want custom_falcon and custom_heron only", drops)
	}
	if f := got["custom_falcon"]; f.Devices != 2 || f.Reason != "new reason" || !f.UpdatedAt.Equal(now) {
		t.Errorf("custom_falcon = %+v, want 2 devices, the latest reason, reported at %v", f, now)
	}
	if h := got["custom_heron"]; h.Devices != 1 || h.Reason != "bad regex" {
		t.Errorf("custom_heron = %+v, want 1 device, \"bad regex\"", h)
	}

	// An older agent's beat (no field) leaves the record; a fixed device's
	// explicit {} clears it.
	beat(tenant, a, now.Add(time.Minute), nil)
	beat(tenant, b, now.Add(time.Minute), map[string]string{})
	drops, err = testDB.CustomDetectorDrops(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(drops) != 1 || drops[0].DetectorID != "custom_falcon" || drops[0].Devices != 1 {
		t.Errorf("after one fixed device and one silent one: %+v, want custom_falcon on 1 device", drops)
	}
}
