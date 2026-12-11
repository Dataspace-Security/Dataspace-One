package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Heartbeat counts are deltas: two beats for the same day and channel add up,
// and another tenant sees none of it.
func TestActivityCountsAccumulate(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "activity-counts")
	device := seedTenant(t, tenant, "actc")
	day := time.Now().UTC().Format("2006-01-02")
	beat := []protocol.ActivityCount{
		{Day: day, Channel: "usb", Evaluated: 3, Reported: 1, NotInspected: 1},
		{Day: "not-a-day", Channel: "usb", Evaluated: 9},
	}
	for i := 0; i < 2; i++ {
		if err := testDB.AddDeviceActivityCounts(ctx, tenant.ID, device.ID, beat); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := testDB.DeviceActivityDays(ctx, tenant.ID, device.ID, time.Now().AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Evaluated != 6 || rows[0].Reported != 2 || rows[0].NotInspected != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	second := seedTenant(t, tenant, "actc2")
	if err := testDB.AddDeviceActivityCounts(ctx, tenant.ID, second.ID, beat[:1]); err != nil {
		t.Fatal(err)
	}
	fleet, err := testDB.TenantActivityDays(ctx, tenant.ID, time.Now().AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet) != 1 || fleet[0].Evaluated != 9 || fleet[0].Reported != 3 {
		t.Fatalf("fleet rows: %+v", fleet)
	}
	other := newTenant(t, "activity-counts-other")
	if rows, err := testDB.TenantActivityDays(ctx, other.ID, time.Now().AddDate(0, 0, -1)); err != nil || len(rows) != 0 {
		t.Fatalf("another tenant read %d fleet rows (err %v)", len(rows), err)
	}
	if rows, err := testDB.DeviceActivityDays(ctx, other.ID, device.ID, time.Now().AddDate(0, 0, -1)); err != nil || len(rows) != 0 {
		t.Fatalf("another tenant read %d rows (err %v)", len(rows), err)
	}
}

// The first receipt for a day stands: the same receipt again is acknowledged,
// a different one is not, and is counted as a conflict.
func TestActivityReceiptFirstStands(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "activity-receipts")
	device := seedTenant(t, tenant, "actr")
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first := protocol.ActivityReceipt{Day: "2026-12-10", Count: 4, SHA256: a}

	got, err := testDB.PutActivityReceipts(ctx, tenant.ID, device.ID, []protocol.ActivityReceipt{first, {Day: "bad", SHA256: a}})
	if err != nil || len(got) != 1 || got[0] != "2026-12-10" {
		t.Fatalf("first: %v %v", got, err)
	}
	if got, err := testDB.PutActivityReceipts(ctx, tenant.ID, device.ID, []protocol.ActivityReceipt{first}); err != nil || len(got) != 1 {
		t.Fatalf("repeat: %v %v", got, err)
	}
	changed := first
	changed.Count, changed.SHA256 = 5, b
	if got, err := testDB.PutActivityReceipts(ctx, tenant.ID, device.ID, []protocol.ActivityReceipt{changed}); err != nil || len(got) != 0 {
		t.Fatalf("a rewritten day was acknowledged: %v %v", got, err)
	}
	// The original still stands.
	if got, err := testDB.PutActivityReceipts(ctx, tenant.ID, device.ID, []protocol.ActivityReceipt{first}); err != nil || len(got) != 1 {
		t.Fatalf("the original receipt no longer matches: %v %v", got, err)
	}
}
