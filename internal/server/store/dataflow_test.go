package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// AggregateDataFlow -- docs/features/05-incident-response-risk.md's
// "Data-flow / lineage visualisation" gap: the event store already knows
// every channel, label, and destination an event touched, and nothing rolled
// it up into "where does our sensitive data actually go". This is that
// rollup, read straight off the same events table ListEvents already reads.

func dataFlowDevice(t *testing.T, tenant store.Tenant, prefix string) store.Device {
	t.Helper()
	device, err := testDB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: prefix + "-MACHINE-1",
		Hostname: prefix + "-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device for %s: %v", prefix, err)
	}
	return device
}

func dataFlowEvent(t *testing.T, tenant store.Tenant, device store.Device, label, channel, destKind, verdict string, enforced bool, risk int, at time.Time) {
	t.Helper()
	_, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: at.Truncate(time.Microsecond),
		Channel:    channel, Operation: "file_copy",
		Label: label, DestinationKind: destKind,
		Verdict: verdict, Enforced: enforced,
		DedupeKey:      uuid.NewString(),
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func edgeFor(t *testing.T, edges []store.DataFlowEdge, label, channel, destKind string) store.DataFlowEdge {
	t.Helper()
	for _, e := range edges {
		if e.Label == label && e.Channel == channel && e.DestinationKind == destKind {
			return e
		}
	}
	t.Fatalf("no edge for (%s, %s, %s) among %d edge(s)", label, channel, destKind, len(edges))
	return store.DataFlowEdge{}
}

func TestAggregateDataFlowGroupsByLabelChannelDestination(t *testing.T) {
	tenant := newTenant(t, "dataflow-group")
	device := dataFlowDevice(t, tenant, "df-group")
	now := time.Now().UTC()

	// Two events on the same edge, one blocked and one not: the aggregate
	// should merge them into one row with events=2 and blocked=1, not two
	// separate rows or a blocked count of 0.
	dataFlowEvent(t, tenant, device, "RESTRICTED", "usb", "removable", "log", false, 40, now)
	dataFlowEvent(t, tenant, device, "RESTRICTED", "usb", "removable", "block", true, 90, now.Add(time.Minute))
	// A different channel is a different edge even with the same label and
	// destination kind -- the whole point of grouping by all three.
	dataFlowEvent(t, tenant, device, "RESTRICTED", "email", "removable", "log", false, 20, now)

	edges, err := testDB.AggregateDataFlow(context.Background(), tenant.ID, time.Time{})
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}

	usb := edgeFor(t, edges, "RESTRICTED", "usb", "removable")
	if usb.Events != 2 {
		t.Errorf("usb edge events = %d, want 2", usb.Events)
	}
	if usb.Blocked != 1 {
		t.Errorf("usb edge blocked = %d, want 1 -- mixing an enforced and an unenforced event into one edge must still count only the enforced one", usb.Blocked)
	}
	if usb.MaxRisk != 90 {
		t.Errorf("usb edge max risk = %d, want 90 (the higher of the two events, not an average or the first)", usb.MaxRisk)
	}
	if !usb.LastSeen.Equal(now.Add(time.Minute).Truncate(time.Microsecond)) {
		t.Errorf("usb edge last seen = %v, want the later of the two events", usb.LastSeen)
	}

	email := edgeFor(t, edges, "RESTRICTED", "email", "removable")
	if email.Events != 1 || email.Blocked != 0 {
		t.Errorf("email edge = %+v, want events=1 blocked=0", email)
	}
}

func TestAggregateDataFlowExcludesUnlabelledEvents(t *testing.T) {
	tenant := newTenant(t, "dataflow-nolabel")
	device := dataFlowDevice(t, tenant, "df-nolabel")

	// No label: nothing matched a detector, so this event carries nothing the
	// data-flow view calls sensitive.
	dataFlowEvent(t, tenant, device, "", "usb", "removable", "log", false, 0, time.Now())
	dataFlowEvent(t, tenant, device, "RESTRICTED", "usb", "removable", "log", false, 30, time.Now())

	edges, err := testDB.AggregateDataFlow(context.Background(), tenant.ID, time.Time{})
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if len(edges) != 1 {
		t.Fatalf("got %d edge(s), want exactly 1 -- the unlabelled event must not appear as its own edge or inflate the labelled one", len(edges))
	}
	if edges[0].Label != "RESTRICTED" {
		t.Errorf("surviving edge label = %q, want RESTRICTED", edges[0].Label)
	}
}

func TestAggregateDataFlowRespectsSinceWindow(t *testing.T) {
	tenant := newTenant(t, "dataflow-since")
	device := dataFlowDevice(t, tenant, "df-since")

	old := time.Now().Add(-72 * time.Hour)
	recent := time.Now().Add(-time.Hour)
	dataFlowEvent(t, tenant, device, "CONFIDENTIAL", "print", "printer", "log", false, 10, old)
	dataFlowEvent(t, tenant, device, "CONFIDENTIAL", "print", "printer", "log", false, 15, recent)

	since := time.Now().Add(-24 * time.Hour)
	edges, err := testDB.AggregateDataFlow(context.Background(), tenant.ID, since)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	edge := edgeFor(t, edges, "CONFIDENTIAL", "print", "printer")
	if edge.Events != 1 {
		t.Errorf("events in window = %d, want 1 -- the event from 72h ago is outside a 24h window", edge.Events)
	}

	// The zero time means the whole history: both events must appear.
	all, err := testDB.AggregateDataFlow(context.Background(), tenant.ID, time.Time{})
	if err != nil {
		t.Fatalf("aggregate (all time): %v", err)
	}
	if got := edgeFor(t, all, "CONFIDENTIAL", "print", "printer").Events; got != 2 {
		t.Errorf("events with no since = %d, want 2 -- a zero time must mean all of it", got)
	}
}

func TestAggregateDataFlowDoesNotCrossTenants(t *testing.T) {
	tenantA := newTenant(t, "dataflow-a")
	tenantB := newTenant(t, "dataflow-b")
	deviceA := dataFlowDevice(t, tenantA, "df-a")
	deviceB := dataFlowDevice(t, tenantB, "df-b")

	dataFlowEvent(t, tenantA, deviceA, "SECRET", "cloud_sync", "cloud", "log", false, 50, time.Now())
	dataFlowEvent(t, tenantB, deviceB, "SECRET", "cloud_sync", "cloud", "log", false, 50, time.Now())

	edgesA, err := testDB.AggregateDataFlow(context.Background(), tenantA.ID, time.Time{})
	if err != nil {
		t.Fatalf("aggregate tenant A: %v", err)
	}
	if got := edgeFor(t, edgesA, "SECRET", "cloud_sync", "cloud").Events; got != 1 {
		t.Errorf("tenant A events = %d, want 1 -- tenant B's identical edge must not be counted in", got)
	}
}
