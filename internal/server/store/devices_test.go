package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
)

// Quarantine marks devices that have gone silent. It is an alert, not an
// enforcement action: the device keeps whatever policy it last received. What
// changes is that a fleet going quiet stops being invisible.

func enrollTestDevice(t *testing.T, tenant store.Tenant, machineID string) store.Device {
	t.Helper()
	d, err := testDB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: machineID,
		Hostname: machineID + ".bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	return d
}

func quarantinedIDs(t *testing.T, tenant store.Tenant) map[string]bool {
	t.Helper()
	devices, err := testDB.ListQuarantinedDevices(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("list quarantined: %v", err)
	}
	out := map[string]bool{}
	for _, d := range devices {
		out[d.ID.String()] = true
	}
	return out
}

func TestQuarantineFlagsSilentDevices(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	silent := enrollTestDevice(t, tenant, "SILENT-1")
	active := enrollTestDevice(t, tenant, "ACTIVE-1")

	now := time.Now()
	if err := testDB.Heartbeat(ctx, tenant.ID, silent.ID, now.Add(-90*24*time.Hour), 1); err != nil {
		t.Fatalf("backdate heartbeat: %v", err)
	}
	if err := testDB.Heartbeat(ctx, tenant.ID, active.ID, now, 1); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	if _, err := testDB.QuarantineStaleDevices(ctx, now.Add(-60*24*time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	flagged := quarantinedIDs(t, tenant)
	if !flagged[silent.ID.String()] {
		t.Error("a device silent for 90 days was not quarantined")
	}
	if flagged[active.ID.String()] {
		t.Error("a device that checked in today was quarantined")
	}
}

// TestQuarantineCountsFromEnrollmentWhenNeverSeen catches the installer that
// enrolled and then never ran again -- a licence seat consumed by a machine
// that has no protection on it.
func TestQuarantineCountsFromEnrollmentWhenNeverSeen(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "NEVER-RAN")

	// Enrolled just now, so a cutoff in the past must not catch it.
	if _, err := testDB.QuarantineStaleDevices(ctx, time.Now().Add(-60*24*time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Fatal("a freshly enrolled device was quarantined")
	}

	// A cutoff in the future stands in for the device having been enrolled long
	// ago without ever checking in.
	if _, err := testDB.QuarantineStaleDevices(ctx, time.Now().Add(time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if !quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Error("a device that enrolled and never checked in was not quarantined")
	}
}

func TestHeartbeatClearsQuarantine(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RETURNED-1")

	if _, err := testDB.QuarantineStaleDevices(ctx, time.Now().Add(time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if !quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Fatal("setup: device was not quarantined")
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 2); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Error("a device that checked in is still quarantined")
	}
}

func TestReenrollmentClearsQuarantine(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "REIMAGED-1")

	if _, err := testDB.QuarantineStaleDevices(ctx, time.Now().Add(time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	// Same machine id: a reimaged laptop coming back.
	if _, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "REIMAGED-1",
		Hostname: "reimaged.bank.example", OS: "windows",
	}); err != nil {
		t.Fatalf("re-enroll: %v", err)
	}

	if quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Error("a re-enrolled device is still quarantined")
	}
}

func TestQuarantineIsIdempotent(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	enrollTestDevice(t, tenant, "SILENT-1")

	cutoff := time.Now().Add(time.Hour)
	first, err := testDB.QuarantineStaleDevices(ctx, cutoff, "no contact")
	if err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	second, err := testDB.QuarantineStaleDevices(ctx, cutoff, "no contact")
	if err != nil {
		t.Fatalf("second sweep: %v", err)
	}

	if first == 0 {
		t.Fatal("the first sweep flagged nothing")
	}
	// Re-flagging on every hourly sweep would reset quarantined_at forever, so
	// "how long has this been quarantined" could never be answered.
	if second != 0 {
		t.Errorf("the second sweep re-flagged %d already-quarantined devices", second)
	}
}

// TestQuarantineListIsTenantScoped: the sweep runs across every tenant, so the
// read path is where isolation has to hold.
func TestQuarantineListIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	enrollTestDevice(t, a, "ALPHA-1")
	deviceB := enrollTestDevice(t, b, "BETA-1")

	if _, err := testDB.QuarantineStaleDevices(ctx, time.Now().Add(time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	if quarantinedIDs(t, a)[deviceB.ID.String()] {
		t.Error("tenant A can see tenant B's quarantined device")
	}
	devices, err := testDB.ListQuarantinedDevices(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.TenantID != a.ID {
			t.Errorf("quarantine list returned a device from tenant %v", d.TenantID)
		}
	}
}

func TestDeviceGroupOf(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	ungrouped := enrollTestDevice(t, tenant, "UNGROUPED-1")
	got, err := testDB.DeviceGroupOf(ctx, tenant.ID, ungrouped.ID)
	if err != nil {
		t.Fatalf("device group of ungrouped device: %v", err)
	}
	if got != nil {
		t.Errorf("group = %v, want nil", got)
	}

	group, err := testDB.CreateDeviceGroup(ctx, tenant.ID, "laptops")
	if err != nil {
		t.Fatal(err)
	}
	grouped, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, DeviceGroupID: &group.ID, MachineID: "GROUPED-1",
		Hostname: "grouped.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll grouped device: %v", err)
	}

	got, err = testDB.DeviceGroupOf(ctx, tenant.ID, grouped.ID)
	if err != nil {
		t.Fatalf("device group of grouped device: %v", err)
	}
	if got == nil || *got != group.ID {
		t.Errorf("group = %v, want %v", got, group.ID)
	}
}
