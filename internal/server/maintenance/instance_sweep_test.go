package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// PRD 32: VDI and cloud devices silent past the tenant's limit are retired
// automatically and may enrol again; ordinary machines are left alone, and a
// device an administrator retired stays refused.
func TestStaleInstancesAreRetiredAndMayReturn(t *testing.T) {
	ctx := context.Background()
	env := storetest.NewIsolatedEnv(t, "instancesweep")
	db := env.DB
	tenant := env.NewTenant(t, "vdi-co")

	enrol := func(machine, kind string) store.Device {
		t.Helper()
		d, err := db.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: machine, Hostname: machine,
			OS: "windows", InstanceKind: kind, InstancePool: map[bool]string{true: "pool-a"}[kind == "vdi"]})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	vdi := enrol("VDI-001", "vdi")
	cloud := enrol("i-0abc", "cloud")
	laptop := enrol("LAPTOP-1", "")

	// Ten days on, nobody has checked in.
	later := time.Now().Add(10 * 24 * time.Hour)
	n, err := SweepTenantInstances(ctx, db, tenant.ID, later)
	if err != nil || n != 2 {
		t.Fatalf("retired %d: %v", n, err)
	}
	states, _ := db.DeviceCoverageStates(ctx, tenant.ID, &laptop.ID)
	if len(states) != 1 || states[0].Retired {
		t.Fatal("an ordinary machine was retired by the instance sweep")
	}

	// The VDI slot comes back: same machine id, same device, live again.
	back := enrol("VDI-001", "vdi")
	if back.ID != vdi.ID {
		t.Fatalf("the slot came back as a new device: %s vs %s", back.ID, vdi.ID)
	}
	states, _ = db.DeviceCoverageStates(ctx, tenant.ID, &vdi.ID)
	if len(states) != 1 || states[0].Retired {
		t.Fatal("the returning slot is still retired")
	}

	// A device an administrator retired is not revived by enrolling.
	// (The cloud instance was auto-retired above; it comes back first.)
	enrol("i-0abc", "cloud")
	if _, err := db.RetireDevice(ctx, tenant.ID, cloud.ID, "decommissioned", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "i-0abc", Hostname: "i-0abc",
		OS: "linux", InstanceKind: "cloud"}); !errors.Is(err, store.ErrDeviceRetired) {
		t.Fatalf("a device retired by hand enrolled again: %v", err)
	}

	// 0 turns the sweep off.
	if err := db.SetInstanceStaleDays(ctx, tenant.ID, 0, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := SweepTenantInstances(ctx, db, tenant.ID, later.Add(30*24*time.Hour)); err != nil || n != 0 {
		t.Fatalf("sweep with the setting off retired %d: %v", n, err)
	}
}
