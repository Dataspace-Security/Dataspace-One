package agentupdate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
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
