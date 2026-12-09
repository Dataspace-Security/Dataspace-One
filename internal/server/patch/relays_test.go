package patch

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A relay at the device's site is offered in its download grant (never
// itself, and never one with no address); a gateway relay may fetch what its
// site is assigned, and nothing else.
func TestRelaysAreOfferedAndAGatewayFetchesOnlyItsSitesPackages(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	ctx := context.Background()
	relay := uuid.New()
	f.exec(t, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1, $2, $3, 'RELAY-01', 'windows')`,
		relay, f.tenant, "m-"+relay.String())
	f.exec(t, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
			groups, site, last_seen, agent_version, enrolled_at, secret_hash)
		values ($1,$2,$3,'RELAY-01','windows','Windows 11 (26100.1)',26100,'x64','["all"]','site','now','1.0','now','s-relay')`,
		uuid.New(), f.tenant, relay.String())

	if _, err := f.s.db.SetPatchRelay(ctx, f.tenant, relay, 8743, false, 1024, "test"); err != nil {
		t.Fatal(err)
	}
	// No address reported yet: not offered.
	g, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil || len(g.Relays) != 0 {
		t.Fatalf("grant %+v %v: a relay with no address was offered", g.Relays, err)
	}
	f.exec(t, `insert into device_facts (tenant_id, device_id, ip_address) values ($1, $2, '10.20.0.5')`, f.tenant, relay)
	g, err = f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil || len(g.Relays) != 1 || g.Relays[0].URL != "https://10.20.0.5:8743" || g.Relays[0].DeviceID != relay.String() {
		t.Fatalf("grant relays %+v %v", g.Relays, err)
	}
	// The relay is not offered itself.
	_ = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		if r := siteRelays(ctx, tx, relay); len(r) != 0 {
			t.Errorf("a relay was offered to itself: %+v", r)
		}
		return nil
	})

	// Not a gateway: refused.
	if _, _, _, err := f.s.RelayObject(ctx, f.tenant, relay, f.sha); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-gateway fetch: %v", err)
	}
	if _, err := f.s.db.SetPatchRelay(ctx, f.tenant, relay, 8743, true, 1024, "test"); err != nil {
		t.Fatal(err)
	}
	redirect, rc, _, err := f.s.RelayObject(ctx, f.tenant, relay, f.sha)
	if err != nil || redirect != "" || rc == nil {
		t.Fatalf("gateway fetch: %q %v", redirect, err)
	}
	body, _ := io.ReadAll(rc)
	rc.Close()
	if int64(len(body)) != f.size {
		t.Fatalf("got %d bytes", len(body))
	}
	// Content nobody at the site is assigned: not found; a device that is
	// not a relay: refused; a malformed name: invalid.
	other := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, _, err := f.s.RelayObject(ctx, f.tenant, relay, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unassigned content: %v", err)
	}
	if _, _, _, err := f.s.RelayObject(ctx, f.tenant, f.device, f.sha); !errors.Is(err, ErrForbidden) {
		t.Fatalf("not a relay: %v", err)
	}
	if _, _, _, err := f.s.RelayObject(ctx, f.tenant, relay, "../etc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad name: %v", err)
	}

	// Listed, then removed.
	rows, err := f.s.db.PatchRelays(ctx, f.tenant)
	if err != nil || len(rows) != 1 || !rows[0].Gateway || rows[0].Hostname != "RELAY-01" || rows[0].RelayURL() != "https://10.20.0.5:8743" {
		t.Fatalf("list %+v %v", rows, err)
	}
	if ok, err := f.s.db.RemovePatchRelay(ctx, f.tenant, relay); !ok || err != nil {
		t.Fatalf("remove %v %v", ok, err)
	}
	g, _ = f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if len(g.Relays) != 0 {
		t.Fatal("a removed relay is still offered")
	}
}

// With sharing on for the site, a device that already holds the package is
// offered to the others; one still downloading is not, nor is anything when
// sharing is off. The ops document of every device at the site says serve.
func TestPeersThatHoldThePackageAreOfferedWhenSharingIsOn(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	ctx := context.Background()
	addPeer := func(name, state, ip string) uuid.UUID {
		id := uuid.New()
		f.exec(t, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1, $2, $3, $4, 'windows')`, id, f.tenant, "m-"+id.String(), name)
		f.exec(t, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,$4,'windows','Windows 11 (26100.1)',26100,'x64','["all"]','site','now','1.0','now',$5)`,
			uuid.New(), f.tenant, id.String(), name, "s-"+name)
		f.exec(t, `insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, updated_at)
			values ($1,$2,$3,$4,0,$5,'now')`, f.tenant, f.depID, id.String(), f.packageI, state)
		f.exec(t, `insert into device_facts (tenant_id, device_id, ip_address) values ($1, $2, $3)`, f.tenant, id, ip)
		return id
	}
	holder := addPeer("HOLDER", "installed", "10.1.0.7")
	addPeer("FETCHING", "downloading", "10.1.0.8")

	g, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil || len(g.Relays) != 0 {
		t.Fatalf("sharing off: %+v %v", g.Relays, err)
	}
	if err := f.s.db.SetPeerSharing(ctx, f.tenant, "site", 9000, 2048, "test"); err != nil {
		t.Fatal(err)
	}
	g, err = f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil || len(g.Relays) != 1 || g.Relays[0].DeviceID != holder.String() || g.Relays[0].URL != "https://10.1.0.7:9000" {
		t.Fatalf("sharing on: %+v %v", g.Relays, err)
	}
	share, err := f.s.db.PeerSharingFor(ctx, f.tenant, f.device)
	if err != nil || share == nil || share.Port != 9000 || share.CacheMB != 2048 {
		t.Fatalf("device's sharing setting %+v %v", share, err)
	}
	sites, err := f.s.db.PeerSharingSites(ctx, f.tenant)
	if err != nil || len(sites) != 1 || sites[0].Devices != 3 {
		t.Fatalf("sites %+v %v", sites, err)
	}
	if ok, err := f.s.db.RemovePeerSharing(ctx, f.tenant, "site"); !ok || err != nil {
		t.Fatal("not removed")
	}
	if share, _ := f.s.db.PeerSharingFor(ctx, f.tenant, f.device); share != nil {
		t.Fatal("still sharing after it was turned off")
	}
}
