package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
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
	if err := testDB.Heartbeat(ctx, tenant.ID, silent.ID, now.Add(-90*24*time.Hour), 1, store.DeviceHealth{}); err != nil {
		t.Fatalf("backdate heartbeat: %v", err)
	}
	if err := testDB.Heartbeat(ctx, tenant.ID, active.ID, now, 1, store.DeviceHealth{}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	if _, err := quarantineStale(ctx, now.Add(-60*24*time.Hour), "no contact"); err != nil {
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
	if _, err := quarantineStale(ctx, time.Now().Add(-60*24*time.Hour), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Fatal("a freshly enrolled device was quarantined")
	}

	// Age this one device rather than sweeping the future: the sweep is
	// system-scoped and a future cutoff would catch every tenant's devices.
	backdateDevice(t, device.ID, 90*24*time.Hour)
	if _, err := quarantineStale(ctx, staleCutoff(), "no contact"); err != nil {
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
	backdateDevice(t, device.ID, 90*24*time.Hour)

	if _, err := quarantineStale(ctx, staleCutoff(), "no contact"); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if !quarantinedIDs(t, tenant)[device.ID.String()] {
		t.Fatal("setup: device was not quarantined")
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 2, store.DeviceHealth{}); err != nil {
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
	backdateDevice(t, device.ID, 90*24*time.Hour)

	if _, err := quarantineStale(ctx, staleCutoff(), "no contact"); err != nil {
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

// quarantineStale runs the sweep the way the maintenance worker does and
// answers with how many devices it flagged.
func quarantineStale(ctx context.Context, cutoff time.Time, reason string) (int64, error) {
	flagged, err := testDB.QuarantineStaleDevicesReturning(ctx, cutoff, reason)
	return int64(len(flagged)), err
}

func TestQuarantineIsIdempotent(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "SILENT-1")
	backdateDevice(t, device.ID, 90*24*time.Hour)

	cutoff := staleCutoff()
	first, err := quarantineStale(ctx, cutoff, "no contact")
	if err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	second, err := quarantineStale(ctx, cutoff, "no contact")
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

// A machine retired on purpose is not "gone quiet": the sweep flagged it
// 60 days later and sent a device-offline webhook for a laptop the operator
// had already taken out of service.
func TestTheSweepLeavesRetiredDevicesAlone(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	retired := enrollTestDevice(t, tenant, "RETIRED-1")
	silent := enrollTestDevice(t, tenant, "SILENT-2")
	backdateDevice(t, retired.ID, 90*24*time.Hour)
	backdateDevice(t, silent.ID, 90*24*time.Hour)
	if _, err := testDB.RetireDevice(ctx, tenant.ID, retired.ID, "decommissioned", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	flagged, err := testDB.QuarantineStaleDevicesReturning(ctx, staleCutoff(), "no contact")
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	for _, d := range flagged {
		if d.ID == retired.ID {
			t.Fatal("the sweep flagged a retired device")
		}
	}
	if !quarantinedIDs(t, tenant)[silent.ID.String()] {
		t.Error("setup: the silent device that is still in the fleet was not flagged")
	}
}

// TestQuarantineListIsTenantScoped: the sweep runs across every tenant, so the
// read path is where isolation has to hold.
func TestQuarantineListIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	deviceA := enrollTestDevice(t, a, "ALPHA-1")
	deviceB := enrollTestDevice(t, b, "BETA-1")
	backdateDevice(t, deviceA.ID, 90*24*time.Hour)
	backdateDevice(t, deviceB.ID, 90*24*time.Hour)

	if _, err := quarantineStale(ctx, staleCutoff(), "no contact"); err != nil {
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

func TestListDeviceGroups(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "alpha")
	b := newTenant(t, "beta")

	if got, err := testDB.ListDeviceGroups(ctx, a.ID); err != nil {
		t.Fatalf("list before any exist: %v", err)
	} else if len(got) != 0 {
		t.Errorf("got %d groups before any were created, want 0", len(got))
	}

	first, err := testDB.CreateDeviceGroup(ctx, a.ID, "branch-laptops")
	if err != nil {
		t.Fatal(err)
	}
	second, err := testDB.CreateDeviceGroup(ctx, a.ID, "hq-desktops")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.CreateDeviceGroup(ctx, b.ID, "beta-laptops"); err != nil {
		t.Fatal(err)
	}

	got, err := testDB.ListDeviceGroups(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d groups, want 2 -- tenant B's group must not appear", len(got))
	}
	// Newest first.
	if got[0].ID != second.ID || got[1].ID != first.ID {
		t.Errorf("order = [%s, %s], want newest first [%s, %s]",
			got[0].Name, got[1].Name, second.Name, first.Name)
	}
	if got[0].CreatedAt.IsZero() {
		t.Error("CreatedAt was not populated")
	}
}

// backdateDevice ages a device so that a sweep with a *past* cutoff catches it.
//
// The tests here used to reach for a cutoff an hour in the future instead,
// which is a neat shortcut and is wrong on a shared database: the sweep is
// deliberately system-scoped -- it is a fleet-wide production job -- so a future
// cutoff matches every device of every tenant, including ones another test
// package created a moment ago and is about to count. That is what made the
// rollout suite fail intermittently under `go test ./...` with
// DLP_TEST_DATABASE_URL, where every package shares one database. With
// testcontainers each package gets its own, which is why CI never saw it.
func backdateDevice(t *testing.T, deviceID uuid.UUID, age time.Duration) {
	t.Helper()
	if _, err := adminConn(t).Exec(context.Background(),
		`update devices set enrolled_at = now() - $2::interval,
		        last_seen_at = case when last_seen_at is null then null
		                            else now() - $2::interval end
		 where id = $1`, deviceID, age.String()); err != nil {
		t.Fatalf("backdate device: %v", err)
	}
}

// staleCutoff is the past cutoff those tests now sweep with. Far enough back
// that only a deliberately backdated device matches it.
func staleCutoff() time.Time { return time.Now().Add(-60 * 24 * time.Hour) }
