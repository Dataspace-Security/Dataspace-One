package agentapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tamper"
)

// An agent uninstalled with its code reports it, and the device record keeps
// the tombstone: the console can tell that machine's silence from one that
// went quiet. A refused attempt does not set it; a heartbeat in the minutes
// the agent is still being removed leaves it; a heartbeat well after it (the
// agent is evidently back) clears it.
func TestAnAuthorisedUninstallReportSetsTheDeviceTombstone(t *testing.T) {
	f := newFixture(t)
	f.server.SetTamper(tamper.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-TOMBSTONE")
	ctx := context.Background()
	device := func() store.Device {
		t.Helper()
		devices, err := f.env.DB.ListDevices(ctx, f.tenant.ID)
		if err != nil || len(devices) != 1 {
			t.Fatalf("list devices: %d, %v", len(devices), err)
		}
		return devices[0]
	}
	report := func(kind string) {
		t.Helper()
		resp, body := f.post(t, f.client(cert), "/api/agent/v1/tamper", protocol.TamperReport{
			Kind: kind, OccurredAt: time.Now().UTC(), Generation: 1})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("report %s: %d %s", kind, resp.StatusCode, body)
		}
	}

	report(protocol.TamperUninstallRefused)
	if d := device(); d.UninstalledAt != nil {
		t.Fatalf("a refused uninstall set the tombstone: %v", d.UninstalledAt)
	}

	report(protocol.TamperUninstallAuthorized)
	d := device()
	if d.UninstalledAt == nil {
		t.Fatal("an authorised uninstall did not set the tombstone")
	}
	at := *d.UninstalledAt

	// The beat a still-running agent sends before its service is removed.
	if err := f.env.DB.Heartbeat(ctx, f.tenant.ID, d.ID, at.Add(time.Minute), 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if d := device(); d.UninstalledAt == nil || !d.UninstalledAt.Equal(at) {
		t.Fatalf("a heartbeat within the grace cleared the tombstone: %v", d.UninstalledAt)
	}

	// Heard from well after: reinstalled keeping its identity.
	later := at.Add(store.UninstallTombstoneGrace + time.Minute)
	if err := f.env.DB.Heartbeat(ctx, f.tenant.ID, d.ID, later, 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if d := device(); d.UninstalledAt != nil {
		t.Fatalf("a heartbeat after the grace left the tombstone: %v", d.UninstalledAt)
	}
}
