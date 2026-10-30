package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Whether the fleet can enforce, as distinct from whether it is configured to.
//
// The distinction exists because the agent fails open when its kernel shim is
// not attached (ADR-0004), so a device in enforce mode with no shim is
// indistinguishable in the console from one that is enforcing -- same mode, same
// heartbeat, same green row, and it blocks nothing. The agent has always
// reported the difference; until 0024 the handler dropped it.

// enforceDevice enrols a device in a mode and heartbeats its shim state.
func enforceDevice(t *testing.T, tenant store.Tenant, name, mode string, shim bool) store.Device {
	t.Helper()
	ctx := context.Background()

	d, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows", Mode: mode,
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := testDB.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 1, store.DeviceHealth{
		ShimHealthy: shim,
	}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
	return d
}

func TestEnforcementStateSeparatesConfiguredFromCapable(t *testing.T) {
	tenant := newTenant(t, "alpha-enforce")
	enforceDevice(t, tenant, "blocking-1", "enforce", true)
	enforceDevice(t, tenant, "blocking-2", "enforce", true)
	enforceDevice(t, tenant, "silent-1", "enforce", false)
	enforceDevice(t, tenant, "watching", "monitor", false)

	got, err := testDB.EnforcementState(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("enforcement state: %v", err)
	}
	if got.InEnforce != 3 {
		t.Fatalf("in enforce %d, want 3", got.InEnforce)
	}
	if got.Blocking != 2 {
		t.Fatalf("blocking %d, want 2", got.Blocking)
	}
	if got.Silent != 1 {
		t.Fatalf("silent %d, want 1: a device set to enforce with no shim blocks nothing",
			got.Silent)
	}
	if got.Monitoring != 1 {
		t.Fatalf("monitoring %d, want 1", got.Monitoring)
	}
}

// A monitor-mode agent has no driver at all and correctly reports no shim.
// Counting it as an enforcement failure would mark every M1 deployment -- the
// whole first sellable milestone -- as a gap for doing exactly what it was told.
func TestAMonitorModeFleetIsNotCountedAsFailingToEnforce(t *testing.T) {
	tenant := newTenant(t, "alpha-monitoronly")
	enforceDevice(t, tenant, "watch-1", "monitor", false)
	enforceDevice(t, tenant, "watch-2", "monitor", false)

	got, err := testDB.EnforcementState(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("enforcement state: %v", err)
	}
	if got.Silent != 0 {
		t.Fatalf("silent %d, want 0: monitor mode is not a failure to enforce", got.Silent)
	}
	if got.InEnforce != 0 || got.Monitoring != 2 {
		t.Fatalf("in enforce %d, monitoring %d", got.InEnforce, got.Monitoring)
	}
}

// A device that has never reported is counted as configured and not as capable.
// It has not said whether it can block, and assuming it can is how a console
// asserts protection that does not exist.
func TestADeviceThatHasNeverReportedIsNotAssumedToBlock(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha-silentdev")

	if _, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "never-checked-in",
		Hostname: "never-checked-in", OS: "windows", Mode: "enforce",
	}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	got, err := testDB.EnforcementState(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("enforcement state: %v", err)
	}
	if got.InEnforce != 1 {
		t.Fatalf("in enforce %d, want 1", got.InEnforce)
	}
	if got.Blocking != 0 {
		t.Fatalf("blocking %d, want 0: silence is not evidence of a shim", got.Blocking)
	}
	if got.Silent != 1 {
		t.Fatalf("silent %d, want 1", got.Silent)
	}
}

// Retired devices leave the counts, as everywhere else: a machine that will
// never report again would otherwise hold the fleet permanently un-enforcing.
func TestRetiredDevicesLeaveTheEnforcementCounts(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha-enforceretire")
	old := enforceDevice(t, tenant, "old-laptop", "enforce", false)
	enforceDevice(t, tenant, "current", "enforce", true)

	if got, _ := testDB.EnforcementState(ctx, tenant.ID); got.Silent != 1 {
		t.Fatalf("precondition: silent %d, want 1", got.Silent)
	}
	if _, err := testDB.RetireDevice(ctx, tenant.ID, old.ID, "replaced", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	got, err := testDB.EnforcementState(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("enforcement state: %v", err)
	}
	if got.Silent != 0 || got.InEnforce != 1 {
		t.Fatalf("a retired device still counts: %+v", got)
	}
}

// The operator with the count needs the machines. "Eleven devices cannot
// enforce" is a shrug; "these eleven, all imaged last Tuesday" is a cause.
func TestTheDevicesThatCannotEnforceAreNamed(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha-namethem")
	enforceDevice(t, tenant, "fine", "enforce", true)
	enforceDevice(t, tenant, "broken-1", "enforce", false)
	enforceDevice(t, tenant, "broken-2", "enforce", false)
	// A monitor-mode device must not appear: it is not failing at anything.
	enforceDevice(t, tenant, "watching", "monitor", false)

	devices, err := testDB.DevicesNotEnforcing(ctx, tenant.ID, 50)
	if err != nil {
		t.Fatalf("devices not enforcing: %v", err)
	}
	if len(devices) != 2 {
		t.Fatalf("%d devices named, want 2", len(devices))
	}
	seen := map[string]bool{}
	for _, d := range devices {
		seen[d.Hostname] = true
	}
	if !seen["broken-1"] || !seen["broken-2"] {
		t.Fatalf("wrong hostnames: %v", seen)
	}
	if seen["watching"] {
		t.Fatal("a monitor-mode device was listed as failing to enforce")
	}
}

// The three fields the agent has always sent and nothing stored, checked end to
// end through the store. Written as one test because the defect was one defect:
// the handler built a DeviceHealth and left them out.
func TestTheDiscardedHealthFieldsSurviveAHeartbeat(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha-healthfields")

	d, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "laptop",
		OS: "windows", Mode: "enforce",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if err := testDB.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 1, store.DeviceHealth{
		ShimHealthy:   true,
		SpoolBytes:    4 << 20,
		UptimeSeconds: 7200,
	}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	conn := adminConn(t)
	var (
		shim   bool
		bytes  int64
		uptime int64
	)
	if err := conn.QueryRow(ctx, `
		select health_shim_healthy, health_spool_bytes, health_uptime_seconds
		from devices where id = $1`, d.ID).Scan(&shim, &bytes, &uptime); err != nil {
		t.Fatalf("read health: %v", err)
	}
	if !shim {
		t.Error("shim health was not stored")
	}
	if bytes != 4<<20 {
		t.Errorf("spool bytes %d, want %d", bytes, 4<<20)
	}
	if uptime != 7200 {
		t.Errorf("uptime %d, want 7200", uptime)
	}

	// And it reaches the console's read path, which is the one that matters.
	devices, err := testDB.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, listed := range devices {
		if listed.ID == d.ID && !listed.ShimHealthy {
			t.Error("shim health is stored but the console cannot see it")
		}
	}
}
