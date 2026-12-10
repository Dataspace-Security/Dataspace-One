package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// A device's distribution region is its patch site's region, else the
// default; it lists the region's relays at other sites, never itself; and
// the patch gate waits for outstanding installs, a restart and a check-in.
func TestDistributionForAndDevicePatched(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tn := env.NewTenant(t, "dist-region")
	mk := func(name string) store.Device {
		d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tn.ID, MachineID: name, Hostname: name, OS: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	dev, relay, far := mk("dev-1"), mk("relay-1"), mk("far-1")
	seen := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	err := env.DB.InTenant(ctx, tn.ID, func(ctx context.Context, tx pgx.Tx) error {
		for _, e := range []struct {
			id   string
			site string
		}{{dev.ID.String(), "BOM-1"}, {relay.ID.String(), "PNQ-2"}, {far.ID.String(), "FRA-1"}} {
			if _, err := tx.Exec(ctx, `
				insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
					groups, site, last_seen, agent_version, enrolled_at, secret_hash)
				values ($1,$2,$3,'h','linux','x',1,'x64','[]',$4,$5,'1.0','now',$3)`,
				store.NewID(), tn.ID, e.id, e.site, seen); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `insert into patch_relays (tenant_id, device_id, site, port) values ($1, $2, 'PNQ-2', 8443)`, tn.ID, relay.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into device_facts (tenant_id, device_id, ip_address) values ($1, $2, '10.2.0.7')`, tn.ID, relay.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := env.DB.DistributionFor(ctx, tn.ID, dev.ID); err != nil || d != nil {
		t.Fatalf("no regions: %+v %v", d, err)
	}
	if err := env.DB.PutDistributionRegion(ctx, tn.ID, store.DistributionRegion{Region: "ap-south-1",
		ObjectStoreURL: "https://mumbai.example/p", Sites: []string{"BOM-1", "PNQ-2"}}); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PutDistributionRegion(ctx, tn.ID, store.DistributionRegion{Region: "eu-central-1", IsDefault: true}); err != nil {
		t.Fatal(err)
	}
	d, err := env.DB.DistributionFor(ctx, tn.ID, dev.ID)
	if err != nil || d == nil || d.Region != "ap-south-1" || d.ObjectStoreURL != "https://mumbai.example/p" ||
		len(d.Relays) != 1 || d.Relays[0].Address != "10.2.0.7" || d.Relays[0].Port != 8443 {
		t.Fatalf("region of dev = %+v %v", d, err)
	}
	if d, _ := env.DB.DistributionFor(ctx, tn.ID, relay.ID); d == nil || len(d.Relays) != 0 {
		t.Fatalf("a relay is offered itself: %+v", d)
	}
	if d, _ := env.DB.DistributionFor(ctx, tn.ID, far.ID); d == nil || d.Region != "eu-central-1" {
		t.Fatalf("unmapped site does not get the default: %+v", d)
	}

	ok, detail, err := env.DB.DevicePatched(ctx, tn.ID, dev.ID, time.Now())
	if err != nil || !ok {
		t.Fatalf("patched = %v %q %v", ok, detail, err)
	}
	if ok, _, _ := env.DB.DevicePatched(ctx, tn.ID, dev.ID, time.Now().Add(2*time.Hour)); ok {
		t.Fatal("patched without a check-in after the drain")
	}
	if ok, detail, _ := env.DB.DevicePatched(ctx, tn.ID, mk("unenrolled").ID, time.Now()); ok || detail == "" {
		t.Fatal("a device not enrolled for patching counts as patched")
	}
}
