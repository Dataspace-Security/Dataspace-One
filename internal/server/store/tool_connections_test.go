package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// A Hyper-V host's agent reports its VMs; the VM whose guest runs an agent
// is matched to that guest's device by the BIOS serial both report, even
// though the VM's name and the guest's host name differ. A serial two live
// devices share matches neither.
func TestHyperVGuestsAreReadFromInventoryAndMatchedBySerial(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "hv-"+uuid.NewString()[:8])
	enroll := func(name string) store.Device {
		d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: name + "-m", Hostname: name, OS: "windows"})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	hostDev, guest, twinA, twinB := enroll("hv-host-01"), enroll("web01"), enroll("twin-a"), enroll("twin-b")

	endpoint := func(d store.Device, hardware, inventory string) {
		if _, err := env.AdminConn(t).Exec(ctx, `
			insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
			    groups, site, last_seen, agent_version, enrolled_at, secret_hash, hardware, inventory)
			values ($1,$2,$3,$4,'windows','11',1,'x64','[]','','now','1','now',$5,$6::jsonb,$7)`,
			store.NewID(), tenant.ID, d.ID.String(), d.Hostname, "s-"+d.ID.String(), hardware, inventory); err != nil {
			t.Fatal(err)
		}
	}
	endpoint(hostDev, `{}`, `[{"kind":"hyperv_vm","id":"vm-guid-1","name":"WEB01-VM","version":"Running","mac":"00:15:5d:0a:0b:0c","serial":"1234-5678-9012"},`+
		`{"kind":"hyperv_vm","id":"vm-guid-2","name":"lab","version":"Off","serial":"DUP-1"},{"kind":"kb","id":"KB5034441"}]`)
	endpoint(guest, `{"serial_number":"1234-5678-9012"}`, `[]`)
	endpoint(twinA, `{"serial_number":"DUP-1"}`, `[]`)
	endpoint(twinB, `{"serial_number":"DUP-1"}`, `[]`)

	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "a@hv.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := env.DB.PutToolConnection(ctx, store.ToolConnection{TenantID: tenant.ID, Kind: "hyperv", Name: "hyperv",
		Config: json.RawMessage(`{}`), Enabled: true, IntervalMinutes: 60}, admin.ID)
	if err != nil {
		t.Fatal(err)
	}

	guests, err := env.DB.HyperVGuests(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 2 {
		t.Fatalf("guests = %+v", guests)
	}
	seen, mapped, err := env.DB.ReplaceToolAssets(ctx, tenant.ID, conn.ID, guests)
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 || mapped != 1 {
		t.Fatalf("seen %d mapped %d, want 2 and 1", seen, mapped)
	}
	assets, err := env.DB.DeviceToolAssets(ctx, tenant.ID, guest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].ExternalID != "vm-guid-1" || assets[0].MatchedBy != "serial" {
		t.Fatalf("guest's assets = %+v", assets)
	}
	var d map[string]any
	_ = json.Unmarshal(assets[0].Details, &d)
	if d["host"] != "hv-host-01" {
		t.Errorf("details = %v", d)
	}
	if twin, _ := env.DB.DeviceToolAssets(ctx, tenant.ID, twinA.ID); len(twin) != 0 {
		t.Errorf("a shared serial matched: %+v", twin)
	}

	// Another tenant reads nothing of this one's.
	other := env.NewTenant(t, "hv-other-"+uuid.NewString()[:8])
	if list, _ := env.DB.ListToolConnections(ctx, other.ID); len(list) != 0 {
		t.Errorf("tenant isolation: %+v", list)
	}
	if g, _ := env.DB.HyperVGuests(ctx, other.ID); len(g) != 0 {
		t.Errorf("tenant isolation for guests: %+v", g)
	}
}
