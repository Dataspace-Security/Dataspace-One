package agentupdate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func TestJudgeIgnoresDevicesAPackageManagerUpdates(t *testing.T) {
	// Three healthy on the version, forty that report "managed": a ring of
	// deb and rpm installs passes on the devices that took the version.
	if ok, why := Judge(store.AgentRingHealth{Devices: 43, OnVersion: 3, Managed: 40}); !ok {
		t.Fatalf("judged unhealthy: %s", why)
	}
	// The same forty reporting "failed" is a bad release.
	if ok, _ := Judge(store.AgentRingHealth{Devices: 43, OnVersion: 3, Failed: 40}); ok {
		t.Fatal("forty failures passed the health check")
	}
}

// A mixed fleet: Windows machines that update themselves, and Linux machines
// installed from the deb whose package manager updates them. The update
// widens on the Windows evidence; had the Linux machines tried the swap and
// failed, as they did before they reported "managed", it would have halted.
func TestAMixedFleetsUpdateIsNotHaltedByPackageInstalls(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	now := time.Now().UTC()

	run := func(linuxState string) Assessment {
		t.Helper()
		tenant := env.NewTenant(t, "agent-update-mixed-"+linuxState)
		device := func(name, os, version, state string) {
			d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: name,
				Hostname: name + ".bank.example", OS: os})
			if err != nil {
				t.Fatal(err)
			}
			if err := env.DB.PinDeviceRing(ctx, tenant.ID, d.ID, store.RingInternal); err != nil {
				t.Fatal(err)
			}
			if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{
				Version: version, State: state, Target: "1.2.0", At: now}); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 4 {
			device(fmt.Sprintf("win-%d", i), "windows", "1.2.0", "updated")
		}
		for i := range 6 {
			device(fmt.Sprintf("deb-%d", i), "linux", "1.1.0", linuxState)
		}
		zero := 0
		u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
			TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
			Speed: "emergency", AutoPromote: true, SoakSeconds: &zero,
			Descriptor: []byte("{}"), Signature: []byte("sig"),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := New(env.DB, nil, nil, func() time.Time { return now.Add(time.Minute) }).Assess(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	if a := run("managed"); a.Unhealthy || !a.Promote || a.Health.Managed != 6 {
		t.Errorf("with package installs reporting managed: %+v", a)
	} else if !strings.Contains(a.Reason, "package manager") {
		t.Errorf("reason %q does not say the package manager updates the rest", a.Reason)
	}
	if a := run("failed"); !a.Unhealthy {
		t.Errorf("six failures out of ten did not halt the update: %+v", a)
	}
}

// The reporting floor: a soaked ring widens on its own only once two or more
// of its devices have checked in running the version since the update entered
// the ring. None, or one, and it waits for a manual promote.
func TestTheReportingFloorDecidesWhetherARingWidensOnItsOwn(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	for _, c := range []struct {
		name      string
		reporting int
		promote   bool
	}{
		{"no devices", 0, false},
		{"one reporting device", 1, false},
		{"two reporting devices", 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := env.NewTenant(t, "agent-update-floor-"+strings.ReplaceAll(c.name, " ", "-"))
			soak := int(Soak / time.Second)
			u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
				TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
				Speed: "standard", AutoPromote: true, SoakSeconds: &soak,
				Descriptor: []byte("{}"), Signature: []byte("sig"),
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for i := range c.reporting {
				pilotOnVersion(t, env, tenant.ID, fmt.Sprintf("pilot-%d", i), u.RingEnteredAt.Add(time.Minute))
			}
			now := u.RingEnteredAt.Add(Soak + time.Minute)
			svc := New(env.DB, nil, nil, func() time.Time { return now })
			a, err := svc.Promote(ctx, u)
			if err != nil {
				t.Fatal(err)
			}
			if a.Promote != c.promote || a.AwaitingDevices == c.promote || a.Unhealthy {
				t.Fatalf("promote %v awaiting devices %v unhealthy %v (%s), want promote %v",
					a.Promote, a.AwaitingDevices, a.Unhealthy, a.Reason, c.promote)
			}
			if a.Health.Reporting != c.reporting {
				t.Errorf("reporting = %d, want %d", a.Health.Reporting, c.reporting)
			}
			after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := int16(store.RingInternal)
			if c.promote {
				want = store.RingCanary
			}
			if after.Status != "rolling" || after.Ring != want {
				t.Errorf("update is %s at ring %d, want rolling at %d", after.Status, after.Ring, want)
			}

			if !c.promote {
				// The manual path: a person promotes it, with no force.
				_, ring, err := svc.PromoteByHand(ctx, tenant.ID, u.ID, false)
				if err != nil || ring != store.RingCanary {
					t.Fatalf("promote by hand = ring %d, %v; want canary", ring, err)
				}
			}

			// A device that lands in the pilot ring after the update left it is
			// still offered the version.
			late, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "late",
				Hostname: "late.bank.example", OS: "windows"})
			if err != nil {
				t.Fatal(err)
			}
			if err := env.DB.PinDeviceRing(ctx, tenant.ID, late.ID, store.RingInternal); err != nil {
				t.Fatal(err)
			}
			offer, ok, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, late.ID, store.AgentUpdateReport{Version: "1.1.0", At: now})
			if err != nil || !ok || offer.Version != "1.2.0" {
				t.Fatalf("late pilot device offered %q (ok %v, %v), want 1.2.0", offer.Version, ok, err)
			}
		})
	}
}

// A device that last checked in before the update entered its ring has told
// us nothing about the ring's soak, even if it reports the version.
func TestAReportBeforeTheRingWasEnteredDoesNotCount(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-floor-stale")
	soak := int(Soak / time.Second)
	u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
		TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
		Speed: "standard", AutoPromote: true, SoakSeconds: &soak,
		Descriptor: []byte("{}"), Signature: []byte("sig"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pilotOnVersion(t, env, tenant.ID, "fresh", u.RingEnteredAt.Add(time.Minute))
	pilotOnVersion(t, env, tenant.ID, "stale", u.RingEnteredAt.Add(-time.Hour))
	now := u.RingEnteredAt.Add(Soak + time.Minute)
	a, err := New(env.DB, nil, nil, func() time.Time { return now }).Assess(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.AwaitingDevices || a.Health.Reporting != 1 {
		t.Fatalf("promote %v awaiting %v reporting %d (%s)", a.Promote, a.AwaitingDevices, a.Health.Reporting, a.Reason)
	}
}

// pilotOnVersion enrolls a pilot-ring device that heartbeats at `at` running
// agent 1.2.0.
func pilotOnVersion(t *testing.T, env *storetest.Env, tenantID uuid.UUID, name string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenantID, MachineID: name,
		Hostname: name + ".bank.example", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PinDeviceRing(ctx, tenantID, d.ID, store.RingInternal); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.Heartbeat(ctx, tenantID, d.ID, at, 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenantID, d.ID, store.AgentUpdateReport{
		Version: "1.2.0", State: "updated", Target: "1.2.0", At: at}); err != nil {
		t.Fatal(err)
	}
}
