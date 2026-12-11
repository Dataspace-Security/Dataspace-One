package agentupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

func TestAutoStartDecision(t *testing.T) {
	ok := AutoInput{Workspace: true, Latest: "1.3.0", General: "1.2.0", WindowOK: true}
	with := func(f func(*AutoInput)) AutoInput { in := ok; f(&in); return in }
	for _, c := range []struct {
		name  string
		in    AutoInput
		start bool
		why   string
	}{
		{"a newer release", ok, true, ""},
		{"a fleet with no version yet", with(func(i *AutoInput) { i.General = "" }), true, ""},
		{"setting off", with(func(i *AutoInput) { i.Workspace = false }), false, "off"},
		{"no release", with(func(i *AutoInput) { i.Latest = "" }), false, "no agent release"},
		{"already started", with(func(i *AutoInput) { i.History.Started = true }), false, "already been started"},
		{"halted or rolled back", with(func(i *AutoInput) { i.History = store.AgentVersionHistory{Started: true, Bad: true} }),
			false, "halted or rolled back"},
		{"fleet already on it", with(func(i *AutoInput) { i.General = "1.3.0" }), false, "already on"},
		{"fleet on something newer", with(func(i *AutoInput) { i.General = "1.4.0" }), false, "already on"},
		{"outside the window", with(func(i *AutoInput) { i.WindowOK, i.WindowWhy = false, "promotion is frozen" }),
			false, "promotion is frozen"},
	} {
		start, why := AutoStartDecision(c.in)
		if start != c.start || !strings.Contains(why, c.why) {
			t.Errorf("%s: start %v (%q), want %v (%q)", c.name, start, why, c.start, c.why)
		}
	}
}

// The automatic updater starts a newly published release once, in the pilot
// ring, and never again; with the setting off it starts nothing; and a
// workspace that existed before 0634 keeps manual starts until it opts in.
func TestAutomaticUpdatesStartANewReleaseOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	dist := t.TempDir()
	release(t, dist, "1.3.0")
	release(t, filepath.Join(dist, "older"), "1.2.0")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := New(env.DB, NewCatalog(dist), edSigner{priv}, nil)

	tenant := env.NewTenant(t, "agent-auto-start")
	setting, err := env.DB.GetAgentAutoUpdate(ctx, tenant.ID)
	if err != nil || !setting.Enabled {
		t.Fatalf("a new workspace has automatic updates %+v, %v; want on", setting, err)
	}
	listed := func() *store.AutoUpdateTenant {
		ts, err := env.DB.AgentAutoUpdateTenants(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range ts {
			if ts[i].TenantID == tenant.ID {
				return &ts[i]
			}
		}
		return nil
	}

	// Off: not looked at, and a pass for it starts nothing.
	if _, err := env.DB.SetAgentAutoUpdate(ctx, tenant.ID, false, "admin@bank.example"); err != nil {
		t.Fatal(err)
	}
	if l := listed(); l != nil {
		t.Errorf("a workspace with the setting off and no automatic devices is listed: %+v", l)
	}
	res, err := svc.AutoUpdateTenant(ctx, store.AutoUpdateTenant{TenantID: tenant.ID})
	if err != nil || res.Started != nil {
		t.Fatalf("setting off: %+v, %v", res, err)
	}
	if rows, _ := env.DB.ListAgentUpdates(ctx, tenant.ID, 10); len(rows) != 0 {
		t.Fatalf("setting off started %d updates", len(rows))
	}

	// On: the newest release starts in the pilot ring, once.
	if _, err := env.DB.SetAgentAutoUpdate(ctx, tenant.ID, true, "admin@bank.example"); err != nil {
		t.Fatal(err)
	}
	l := listed()
	if l == nil || !l.Workspace {
		t.Fatalf("listed = %+v", l)
	}
	res, err = svc.AutoUpdateTenant(ctx, *l)
	if err != nil || res.Started == nil {
		t.Fatalf("first pass: %+v, %v", res, err)
	}
	if u := res.Started; u.Version != "1.3.0" || u.Ring != store.RingInternal || u.Speed != "standard" ||
		!u.AutoPromote || u.StartedBy != nil {
		t.Errorf("started %+v", u)
	}
	for range 2 {
		res, err = svc.AutoUpdateTenant(ctx, *l)
		if err != nil || res.Started != nil || !strings.Contains(res.Reason, "already been started") {
			t.Fatalf("later pass: %+v, %v", res, err)
		}
	}
	rows, err := env.DB.ListAgentUpdates(ctx, tenant.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d updates (%v), want exactly one", len(rows), err)
	}

	// Halted: never started again by the updater.
	if err := svc.Halt(ctx, tenant.ID, rows[0].ID, "bad build"); err != nil {
		t.Fatal(err)
	}
	res, err = svc.AutoUpdateTenant(ctx, *l)
	if err != nil || res.Started != nil || !strings.Contains(res.Reason, "halted or rolled back") {
		t.Fatalf("after a halt: %+v, %v", res, err)
	}
}

// A held device is offered nothing by its ring; an always-automatic one is
// offered the release before any rollout, and the newest rollout whatever
// its ring; Update now reaches a held device.
func TestDeviceAgentUpdateModes(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	dist := t.TempDir()
	release(t, dist, "1.3.0")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := New(env.DB, NewCatalog(dist), edSigner{priv}, nil)
	tenant := env.NewTenant(t, "agent-device-modes")
	if _, err := env.DB.SetAgentAutoUpdate(ctx, tenant.ID, false, "admin@bank.example"); err != nil {
		t.Fatal(err)
	}

	device := func(name, mode string, ring int16) store.Device {
		t.Helper()
		d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: name,
			Hostname: name + ".bank.example", OS: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.DB.PinDeviceRing(ctx, tenant.ID, d.ID, ring); err != nil {
			t.Fatal(err)
		}
		if _, err := env.DB.SetDeviceAgentUpdateMode(ctx, tenant.ID, d.ID, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	offered := func(d store.Device) string {
		t.Helper()
		u, ok, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{Version: "1.2.0"})
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return ""
		}
		// What the device gets verifies under the tenant's key.
		if _, err := selfupdate.VerifyOffer(protocol.AgentUpdate{Version: u.Version, Rollback: u.Rollback,
			Descriptor: u.Descriptor, Signature: u.Signature}, pub, "dssone-agent-linux-amd64"); err != nil {
			t.Fatalf("%s: offer does not verify: %v", d.MachineID, err)
		}
		return u.Version
	}
	follow := device("follow", store.DeviceUpdateFollow, store.RingInternal)
	held := device("held", store.DeviceUpdateHold, store.RingInternal)
	auto := device("auto", store.DeviceUpdateAuto, store.RingGeneral)
	lateFollow := device("late", store.DeviceUpdateFollow, store.RingGeneral)

	// No rollout, setting off: only the always-automatic device is offered
	// the release, on its own.
	res, err := svc.AutoUpdateTenant(ctx, store.AutoUpdateTenant{TenantID: tenant.ID, AutoDevices: true})
	if err != nil || res.Started != nil || res.Offered != 1 {
		t.Fatalf("auto devices pass: %+v, %v", res, err)
	}
	if got := offered(auto); got != "1.3.0" {
		t.Errorf("auto device offered %q", got)
	}
	for _, d := range []store.Device{follow, held, lateFollow} {
		if got := offered(d); got != "" {
			t.Errorf("%s offered %q with no rollout", d.MachineID, got)
		}
	}
	if res, _ := svc.AutoUpdateTenant(ctx, store.AutoUpdateTenant{TenantID: tenant.ID, AutoDevices: true}); res.Offered != 0 {
		t.Errorf("offered again: %+v", res)
	}

	// A rollout in the pilot ring: the follower there takes it, the held
	// one does not, the general-ring follower waits for its ring.
	if _, err := svc.Start(ctx, tenant.ID, "1.3.0", "standard", nil); err != nil {
		t.Fatal(err)
	}
	if got := offered(follow); got != "1.3.0" {
		t.Errorf("pilot follower offered %q", got)
	}
	if got := offered(held); got != "" {
		t.Errorf("held device offered %q", got)
	}
	if got := offered(lateFollow); got != "" {
		t.Errorf("general-ring follower offered %q before its ring", got)
	}
	if got := offered(auto); got != "1.3.0" {
		t.Errorf("auto device offered %q", got)
	}

	// Update now reaches the held device, and a device already on the
	// version is not offered it.
	o, err := svc.PrepareDeviceOffer(ctx, tenant.ID, held.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PutDeviceAgentUpdateOffer(ctx, o); err != nil {
		t.Fatal(err)
	}
	if got := offered(held); got != "1.3.0" {
		t.Errorf("held device after Update now offered %q", got)
	}
	d, err := env.DB.DeviceAgentUpdateOf(ctx, tenant.ID, held.ID)
	if err != nil || d.Mode != store.DeviceUpdateHold || d.DirectOffer == nil || *d.DirectOffer != "1.3.0" {
		t.Errorf("device = %+v, %v", d, err)
	}
	if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, held.ID, store.AgentUpdateReport{Version: "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareDeviceOffer(ctx, tenant.ID, held.ID, "1.3.0", nil); err == nil {
		t.Error("Update now to the version the device runs was accepted")
	}
}
