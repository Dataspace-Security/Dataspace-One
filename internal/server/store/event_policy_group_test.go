package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The event list carries the deciding policy and the device's group, which
// the console's "Allow this USB device" reads to start the rule in that
// policy's stage and scoped to that group.
func TestListEventsCarriesPolicyAndDeviceGroup(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	grouped := enrollTestDevice(t, tenant, "EVGROUP-1")
	loose := enrollTestDevice(t, tenant, "EVGROUP-2")
	group, err := testDB.CreateDeviceGroup(ctx, tenant.ID, "finance-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminConn(t).Exec(ctx, `update devices set device_group_id = $1 where id = $2`,
		group.ID, grouped.ID); err != nil {
		t.Fatal(err)
	}
	policyID := uuid.New()

	ingest := func(device uuid.UUID, policy *uuid.UUID) {
		t.Helper()
		if _, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: device,
			OccurredAt: time.Now().Truncate(time.Microsecond),
			Channel:    "usb", Operation: "file_copy", Verdict: "block",
			DedupeKey: uuid.NewString(), PolicyID: policy,
		}, nil); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	ingest(grouped.ID, &policyID)
	ingest(loose.ID, nil)

	events, err := testDB.ListEvents(ctx, tenant.ID, store.EventFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range events {
		switch e.DeviceID {
		case grouped.ID:
			seen++
			if e.PolicyID == nil || *e.PolicyID != policyID {
				t.Errorf("grouped device's event: policy %v, want %s", e.PolicyID, policyID)
			}
			if e.DeviceGroupID == nil || *e.DeviceGroupID != group.ID {
				t.Errorf("grouped device's event: group %v, want %s", e.DeviceGroupID, group.ID)
			}
		case loose.ID:
			seen++
			if e.PolicyID != nil || e.DeviceGroupID != nil {
				t.Errorf("ungrouped device's event: policy %v group %v, want neither", e.PolicyID, e.DeviceGroupID)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("listed %d of the 2 events", seen)
	}
}
