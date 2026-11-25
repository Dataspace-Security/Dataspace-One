package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// A device installed from the deb or rpm reports "managed" for an offer: its
// package manager updates it. The heartbeat must keep that state (0108), and
// the ring's health must count it apart from the failures that halt an
// update, so a mixed fleet's rollout is not stopped by machines that were
// never going to update themselves.
func TestManagedDevicesAreNotCountedAsFailures(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "agent-update-managed")
	now := time.Now().UTC()

	report := func(machine, version, state string) store.Device {
		t.Helper()
		d := enrollTestDevice(t, tenant, machine)
		if err := testDB.PinDeviceRing(ctx, tenant.ID, d.ID, store.RingInternal); err != nil {
			t.Fatal(err)
		}
		if _, _, err := testDB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{
			Version: version, State: state, Target: "1.2.0", At: now,
		}); err != nil {
			t.Fatalf("check in %s: %v", machine, err)
		}
		return d
	}
	for _, m := range []string{"deb-1", "deb-2", "deb-3", "rpm-1"} {
		report(m, "1.1.0", "managed")
	}
	report("win-1", "1.2.0", "updated")
	report("win-2", "1.2.0", "updated")
	report("win-3", "1.2.0", "updated")
	failed := report("win-4", "1.1.0", "failed")

	h, err := testDB.AgentRingHealthFor(ctx, tenant.ID, store.RingInternal, "1.2.0", now.Add(-time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if h.Devices != 8 || h.OnVersion != 3 || h.Managed != 4 || h.Failed != 1 || h.Refused != 0 {
		t.Fatalf("health = %+v, want 8 devices: 3 on 1.2.0, 4 managed, 1 failed", h)
	}
	if h.Taken() != 4 {
		t.Errorf("taken = %d, want 4: the managed devices have not tried the version", h.Taken())
	}

	d, err := testDB.DeviceAgentUpdateOf(ctx, tenant.ID, failed.ID)
	if err != nil || d.State == nil || *d.State != "failed" {
		t.Fatalf("device update state = %+v, %v", d, err)
	}

	states, err := testDB.AgentUpdateStates(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, s := range states {
		got[s.State] = s.Devices
	}
	if got["managed"] != 4 || got["updated"] != 3 || got["failed"] != 1 {
		t.Errorf("states = %v", got)
	}

	// Once the package repository carries the version, a managed device
	// runs it and counts as on it like any other.
	deb := report("deb-4", "1.2.0", "managed")
	h, err = testDB.AgentRingHealthFor(ctx, tenant.ID, store.RingInternal, "1.2.0", now.Add(-time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if h.OnVersion != 4 || h.Managed != 4 {
		t.Errorf("after deb-4 (%s) took 1.2.0 from its repository: %+v", deb.MachineID, h)
	}
}
