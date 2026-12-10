package infrapatch

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// ESXi through vLCM (refused without DRS), and a Proxmox node whose VMs are
// migrated off before its agent upgrades it.
func TestHypervisorChangesThroughVLCMAndProxmox(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.factory.vc = &fakeVC{drs: false, compliant: "COMPLIANT"}
	// A hypervisor target is configured once, as a connected tool; patching
	// names the connection and takes no address or credential of its own.
	if _, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindVCenter, Name: "vc1", Address: "vc1.lab",
		Config: TargetConfig{Username: "svc@vsphere.local"}, Secret: "pw"}); err == nil {
		t.Fatal("a vCenter target with its own credential was accepted")
	}
	f.toolConn(t, KindVCenter, "vc-lab", "https://vc1.lab", `{"username":"svc@vsphere.local"}`, "pw")
	f.toolConn(t, KindProxmox, "pve-lab", "https://pve1.lab:8006", `{"token_id":"dss@pve!patch"}`, "uuid")
	if _, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindVCenter, Name: "vc1", ToolConnection: "pve-lab"}); err == nil {
		t.Fatal("a vCenter target on a Proxmox connection was accepted")
	}
	vc, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindVCenter, Name: "vc1", ToolConnection: "vc-lab"})
	if err != nil {
		t.Fatal(err)
	}
	if vc, err = f.s.RefreshTarget(ctx, f.tenant, f.alice, vc.ID); err != nil {
		t.Fatal(err)
	}
	if vc.ToolConnection != "vc-lab" || vc.Address != "vc1.lab" || f.factory.hvTarget.Config.Username != "svc@vsphere.local" ||
		f.factory.hvSecret != "pw" {
		t.Fatalf("vCenter read through its connection: target %+v, opened with %q", f.factory.hvTarget, f.factory.hvSecret)
	}
	// Rotating the credential on the connection is what patching uses next.
	f.toolConn(t, KindVCenter, "vc-lab", "https://vc1.lab", `{"username":"svc@vsphere.local"}`, "pw2")
	if _, err = f.s.RefreshTarget(ctx, f.tenant, f.alice, vc.ID); err != nil || f.factory.hvSecret != "pw2" {
		t.Fatalf("after rotating on the connection: %q %v", f.factory.hvSecret, err)
	}
	if assets, _ := f.s.Inventory(ctx, f.tenant, CatHypervisor); len(assets) != 1 || assets[0].Product != "esxi" || assets[0].Version != "8.0.2" {
		t.Fatalf("esxi assets = %+v", assets)
	}
	esxi := NewChange{Category: CatHypervisor, Title: "ESXi 8.0 U3", Product: "esxi", TargetVersion: "8.0.3",
		TargetIDs: []uuid.UUID{vc.ID}, VCenterCluster: "domain-c8", WindowID: f.open, Recovery: VendorRecovery(KindVCenter),
		Reason: "VMSA-2024-0013 hypervisor escape"}
	c, err := f.s.RequestChange(ctx, f.tenant, f.alice, esxi)
	if err != nil {
		t.Fatal(err)
	}
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	if c, _ = f.s.Advance(ctx, f.tenant, c.ID); c.Status != StatusFailed || !strings.Contains(c.Error, "DRS is off") {
		t.Fatalf("without DRS = %s %q", c.Status, c.Error)
	}
	f.factory.vc.drs = true
	c, _ = f.s.RequestChange(ctx, f.tenant, f.alice, esxi)
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	for i := 0; i < 8 && (c.Active() || c.Status == StatusPending); i++ {
		c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	}
	if c.Status != StatusSucceeded || strings.Join(f.factory.vc.calls, ",") != "check domain-c8,apply domain-c8" {
		t.Fatalf("esxi change = %s %q %v", c.Status, c.Error, f.factory.vc.calls)
	}

	f.factory.px = &fakePX{vms: map[string][]int{"pve1": {100, 101}}}
	px, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindProxmox, Name: "pve-api", ToolConnection: "pve-lab"})
	if err != nil {
		t.Fatal(err)
	}
	if px.Address != "pve1.lab:8006" || px.Config.Username != "dss@pve!patch" {
		t.Fatalf("proxmox target = %+v", px)
	}
	node := f.device(t, "pve1", `[{"kind":"hypervisor","id":"proxmox-ve","version":"8.1.10"}]`)
	cl, err := f.s.SaveCluster(ctx, f.tenant, f.alice, Cluster{Name: "pve", Product: "proxmox-ve",
		Members: []Member{{DeviceID: node, Role: RoleNode, Node: "pve1", MigrateTo: "pve2"}}})
	if err != nil {
		t.Fatal(err)
	}
	c, err = f.s.RequestChange(ctx, f.tenant, f.alice, NewChange{Category: CatHypervisor, Title: "Proxmox 8.1.10",
		Product: "proxmox-ve", TargetVersion: "8.1.10", ClusterID: &cl.ID, TargetIDs: []uuid.UUID{px.ID}, WindowID: f.open,
		Recovery: VendorRecovery(KindProxmox), Reason: "pve-manager security update",
		Scripts: ChangeScripts{Patch: f.script("apt-dist-upgrade", "")}})
	if err != nil {
		t.Fatal(err)
	}
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	for i := 0; i < 8 && (c.Active() || c.Status == StatusPending); i++ {
		c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	}
	if f.factory.hvSecret != "uuid" {
		t.Errorf("proxmox opened with %q, want the connection's token", f.factory.hvSecret)
	}
	if c.Status != StatusSucceeded || strings.Join(f.factory.px.migrated, ",") != "100>pve2,101>pve2" {
		t.Fatalf("proxmox change = %s %q %v", c.Status, c.Error, f.factory.px.migrated)
	}
	if got := strings.Join(f.hosts.order, " "); got != "pve1:apt-dist-upgrade" {
		t.Fatalf("host steps = %s", got)
	}
}
