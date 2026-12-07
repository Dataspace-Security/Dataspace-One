package agent

import (
	"context"
	"os"
	"testing"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// P10: an installer that says "not applicable" is recorded as such: not a
// failure, no retry, the payload is not needed any more.
func TestNotApplicableInstallIsNotAFailure(t *testing.T) {
	e := newTPEnv(t, nil)
	e.plat.res = Result{State: "not_applicable", ExitCode: 0x80240017, Detail: "wusa: update not applicable"}
	name := e.stage(nil)
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false)
	if err != nil || rep.State != TargetNotApplicable {
		t.Fatalf("rep=%+v err=%v, want not_applicable", rep, err)
	}
	got := e.item(name)
	if got.State.State != TargetNotApplicable || got.State.LastError != "" {
		t.Fatalf("state = %+v", got.State)
	}
	if hop, ok := nextHop(TargetInstalling, TargetNotApplicable); !ok || hop != TargetNotApplicable {
		t.Fatalf("nextHop(installing, not_applicable) = %q %v", hop, ok)
	}
}

// P10: wusa 0x80070BC9 (a restart for an earlier change is pending) defers
// the MSU and keeps its payload; it is not a failure, and the sync reports
// a deferral with no time (a restart wait).
func TestRestartWaitDefersInsteadOfFailing(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	u := uint32(exitFailRebootRequired)
	e.plat.res = classifyInstall("msu", int(int32(u)))
	if e.plat.res.State != "deferred" {
		t.Fatalf("classifyInstall = %+v", e.plat.res)
	}
	name := e.stage(nil)
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", false)
	if err != nil || rep.State != TargetDeferred {
		t.Fatalf("rep=%+v err=%v, want deferred", rep, err)
	}
	got := e.item(name)
	if got.State.State != TargetDeferred || !got.State.DeferredUntil.IsZero() || !got.State.RetryAfter.After(e.clk.Now()) {
		t.Fatalf("state = %+v", got.State)
	}
	if _, err := os.Stat(got.PayloadPath()); err != nil {
		t.Fatal("the payload of a deferred install was deleted; the retry after the restart needs it")
	}
	// The next pass does not run wusa again before RetryAfter.
	e.m.evaluate(context.Background(), got)
	if i, _, _ := e.plat.counts(); i != 1 {
		t.Fatalf("installs = %d, want 1", i)
	}
	// The server hears every hop in order: never failed, ending deferred
	// with no time.
	for range 6 {
		e.m.sync(context.Background(), e.clk.Now())
	}
	var hops []string
	for _, req := range e.api.syncLog() {
		for _, r := range req.Targets {
			hops = append(hops, r.State)
			if r.State == TargetFailed {
				t.Fatalf("a restart wait was reported failed: %+v", r)
			}
			if r.State == TargetDeferred && r.DeferredUntil != "" {
				t.Fatalf("restart wait sent deferred_until %q", r.DeferredUntil)
			}
		}
	}
	if len(hops) == 0 || hops[len(hops)-1] != TargetDeferred {
		t.Fatalf("hops = %v, want ... deferred", hops)
	}
}

// P7: a duplicate delivery reads the machine back as installed only when it
// shows the package at its version or later.
func TestDuplicateDeliveryNeedsTheVersion(t *testing.T) {
	msi := manifest.Package{Kind: "msi", ProductCode: "{A}", Version: "2.0"}
	deb := manifest.Package{Kind: "deb", PackageName: "curl", Version: "8.5"}
	drv := manifest.Package{Kind: manifest.KindDriver, Version: "10.0.2", Driver: &manifest.Driver{InfName: "NetRtwLan.inf"}}
	cases := []struct {
		name string
		pkg  manifest.Package
		it   patchtypes.InventoryItem
		want bool
	}{
		{"msi current", msi, patchtypes.InventoryItem{Kind: "product", ID: "{a}", Version: "2.0"}, true},
		{"msi older", msi, patchtypes.InventoryItem{Kind: "product", ID: "{A}", Version: "1.9"}, false},
		{"msi unknown version", msi, patchtypes.InventoryItem{Kind: "product", ID: "{A}"}, false},
		{"deb newer", deb, patchtypes.InventoryItem{Kind: "pkg", ID: "curl", Version: "8.6"}, true},
		{"deb older", deb, patchtypes.InventoryItem{Kind: "pkg", ID: "curl", Version: "8.4"}, false},
		{"driver current", drv, patchtypes.InventoryItem{Kind: "driver", ID: "netrtwlan.inf", Version: "10.0.2"}, true},
		{"driver older", drv, patchtypes.InventoryItem{Kind: "driver", ID: "netrtwlan.inf", Version: "10.0.1"}, false},
		{"msu by kb", manifest.Package{Kind: "msu", KB: "KB1"}, patchtypes.InventoryItem{Kind: "kb", ID: "kb1"}, true},
	}
	for _, c := range cases {
		if got := copyAtVersion(c.pkg, c.it); got != c.want {
			t.Errorf("%s: copyAtVersion = %v, want %v", c.name, got, c.want)
		}
	}
}

// P3/P1: driver inventory has the shape channelInventory (and the
// simulator) use: lower-case original INF name plus the driver version.
func TestDriverInventoryShape(t *testing.T) {
	p := manifest.Package{Kind: manifest.KindDriver, Title: "Wi-Fi", Version: "10.0.2", Driver: &manifest.Driver{InfName: "NetRtwLan.inf"}}
	want, why := channelInventory(p)
	if why != "" || want.ID != "netrtwlan.inf" || want.Version != "10.0.2" {
		t.Fatalf("channelInventory = %+v %q", want, why)
	}
	if got := originalInfName(`C:\Windows\System32\DriverStore\FileRepository\netrtwlan.inf_amd64_0123\NetRtwLan.inf`); got != want.ID {
		t.Fatalf("originalInfName = %q", got)
	}
	var set driverSet
	set.add("NetRtwLan.inf", "10.0.2", "Wi-Fi")
	set.add("netrtwlan.inf", "10.0.2", "Wi-Fi (second device)")
	set.add("netrtwlan.inf", "", "no version")
	set.add("other.inf", "1.0", "Other")
	if len(set.items) != 2 || set.items[0].Kind != want.Kind || set.items[0].ID != want.ID || set.items[0].Version != want.Version {
		t.Fatalf("driver set = %+v", set.items)
	}
	if !copyAtVersion(p, set.items[0]) {
		t.Fatal("the inventory item does not prove the driver package")
	}
}
