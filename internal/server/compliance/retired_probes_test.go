package compliance

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// A retired laptop never checks in again, keeps whatever agent version it
// last ran, and keeps the last clock it reported -- by design. Counting it
// left fleet_reporting, agent_versions_current and clock_sanity holding a
// control open for a machine the tenant had already dealt with, with no
// action on the page that could close it: "13 of 14 devices have not checked
// in", where the 14th was the stolen laptop. fleet_delivery already skips
// retired devices (TestARetiredDeviceDoesNotHoldTheControlOpen); these three
// must agree with it.
func TestRetiredDevicesDoNotCountAgainstTheFleet(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "retiredprobes")
	db, tenant := env.DB, env.NewTenant(t, "alpha-retiredprobes")
	ctx := context.Background()
	now := time.Now()

	enrol := func(name, version string, seen time.Time) store.Device {
		t.Helper()
		d, err := db.EnrollDevice(ctx, store.Device{
			TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows", AgentVersion: version,
		})
		if err != nil {
			t.Fatalf("enroll %s: %v", name, err)
		}
		if err := db.Heartbeat(ctx, tenant.ID, d.ID, seen, 1, store.DeviceHealth{}); err != nil {
			t.Fatalf("heartbeat %s: %v", name, err)
		}
		return d
	}

	// A healthy live machine, and a retired one that is wrong in every way
	// these probes look at: silent for a week, an old agent, a fast clock
	// on its last heartbeat.
	enrol("live", "1.4.0", now)
	gone := enrol("stolen", "1.2.0", now.Add(30*time.Minute))
	if err := db.Heartbeat(ctx, tenant.ID, gone.ID, now.Add(30*time.Minute), 1, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RetireDevice(ctx, tenant.ID, gone.ID, "stolen", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}
	// Silence it after the clock check's heartbeat: last seen a week ago.
	weekAgo := now.Add(-7 * 24 * time.Hour)
	silent := enrol("stolen-old", "1.2.0", weekAgo)
	if _, err := db.RetireDevice(ctx, tenant.ID, silent.ID, "stolen", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	clock := func() time.Time { return now }
	for _, tc := range []struct {
		probe Probe
		why   string
	}{
		{&fleetReporting{db: db, now: clock}, "a retired laptop counted as not checking in"},
		{&agentVersionsCurrent{db: db}, "a retired laptop's old agent counted as version spread"},
		{&clockSanity{db: db, now: clock}, "a retired laptop's last clock counted as skew"},
	} {
		got, err := tc.probe.Run(ctx, tenant.ID)
		if err != nil {
			t.Fatalf("%s: run: %v", tc.probe.ID(), err)
		}
		if got.Status != StatusSatisfied {
			t.Errorf("%s = %s (%s): %s", tc.probe.ID(), got.Status, got.Summary, tc.why)
		}
	}
}
