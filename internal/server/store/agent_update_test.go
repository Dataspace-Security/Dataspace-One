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

// A package-installed agent reports "installing" while the system installer
// runs (0633). It counts as updating, and as silent when it never comes back
// from the install, exactly like a binary restarting into the version.
func TestInstallingDevicesCountAsUpdatingThenSilent(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "agent-update-installing")
	now := time.Now().UTC()

	report := func(machine, state string, at time.Time) {
		t.Helper()
		d := enrollTestDevice(t, tenant, machine)
		if err := testDB.PinDeviceRing(ctx, tenant.ID, d.ID, store.RingInternal); err != nil {
			t.Fatal(err)
		}
		if _, _, err := testDB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{
			Version: "1.1.0", State: state, Target: "1.2.0", At: at,
		}); err != nil {
			t.Fatalf("check in %s: %v", machine, err)
		}
		dev, err := testDB.DeviceAgentUpdateOf(ctx, tenant.ID, d.ID)
		if err != nil || dev.State == nil || *dev.State != state {
			t.Fatalf("%s: stored state = %+v, %v", machine, dev, err)
		}
	}
	report("deb-1", "installing", now)
	report("msi-1", "installing", now)

	h, err := testDB.AgentRingHealthFor(ctx, tenant.ID, store.RingInternal, "1.2.0", now.Add(-time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if h.Updating != 2 || h.Silent != 0 {
		t.Fatalf("while installing: %+v", h)
	}
	// Their last word was "installing", and they have not been heard from
	// since the cutoff: the install never came back.
	h, err = testDB.AgentRingHealthFor(ctx, tenant.ID, store.RingInternal, "1.2.0", now.Add(time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if h.Silent != 2 || h.Updating != 0 {
		t.Fatalf("after the silence cutoff: %+v", h)
	}
}

// An older package agent said "managed" (install by hand). Once the device
// reports a different version it was upgraded, and that state describes an
// agent that is gone: it is cleared, not left telling the console to install
// by hand. A heartbeat on the same version keeps it.
func TestManagedStateClearsWhenTheVersionChanges(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "agent-update-managed-clears")
	now := time.Now().UTC()
	d := enrollTestDevice(t, tenant, "deb-upgraded")
	checkIn := func(version, state string) {
		t.Helper()
		if _, _, err := testDB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{
			Version: version, State: state, Target: "1.1.0", At: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	stateOf := func() string {
		t.Helper()
		u, err := testDB.DeviceAgentUpdateOf(ctx, tenant.ID, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if u.State == nil {
			return ""
		}
		return *u.State
	}

	checkIn("1.0.0", "managed")
	checkIn("1.0.0", "")
	if got := stateOf(); got != "managed" {
		t.Fatalf("same version, no state: %q, want managed kept", got)
	}
	checkIn("1.2.0", "")
	if got := stateOf(); got != "" {
		t.Fatalf("after an upgrade: %q, want the managed state cleared", got)
	}
}
