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
	vc, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindVCenter, Name: "vc1", Address: "vc1.lab",
		Config: TargetConfig{Username: "svc@vsphere.local"}, Secret: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if vc, err = f.s.RefreshTarget(ctx, f.tenant, f.alice, vc.ID); err != nil {
		t.Fatal(err)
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
	px, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindProxmox, Name: "pve-api", Address: "pve1.lab:8006",
		Config: TargetConfig{Username: "dss@pve!patch"}, Secret: "uuid"})
	if err != nil {
		t.Fatal(err)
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
	if c.Status != StatusSucceeded || strings.Join(f.factory.px.migrated, ",") != "100>pve2,101>pve2" {
		t.Fatalf("proxmox change = %s %q %v", c.Status, c.Error, f.factory.px.migrated)
	}
	if got := strings.Join(f.hosts.order, " "); got != "pve1:apt-dist-upgrade" {
		t.Fatalf("host steps = %s", got)
	}
}
