package simulate_test

// The simulation breakdown (gap GA21): per channel, per device with the
// person, and the Enforce / Monitor split.

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

func TestTheBreakdownSplitsByChannelDeviceAndMode(t *testing.T) {
	h := newHarness(t)
	h.record(t, 4, nil) // usb, priya
	h.record(t, 2, func(e *protocol.Event) {
		e.Channel = "browser_upload"
		e.Destination = protocol.Destination{Kind: "web", Domain: "drive.google.com"}
		e.Actor.User = "ravi@alpha.example"
	})

	// Monitor-mode device (the harness default): blocking matches only log.
	res, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.ByChannel["usb"] != 4 || res.ByChannel["browser_upload"] != 2 {
		t.Errorf("by channel = %v", res.ByChannel)
	}
	if res.MonitorMatched != 6 || res.EnforceMatched != 0 || res.OnlyLogged != 6 || res.WouldStop != 0 {
		t.Errorf("monitor split = %+v", res)
	}
	if len(res.Devices) != 1 {
		t.Fatalf("devices = %+v", res.Devices)
	}
	d := res.Devices[0]
	if d.Hostname != "laptop-1" || d.Matched != 6 || d.User != "priya@alpha.example" || d.Mode != "monitor" {
		t.Errorf("device row = %+v, want laptop-1 with its most frequent person", d)
	}

	// The same device set to enforce: the blocking matches are stopped.
	if err := h.env.DB.InTenant(context.Background(), h.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update devices set mode = 'enforce'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	res, err = h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.EnforceMatched != 6 || res.WouldStop != 6 || res.OnlyLogged != 0 || res.Devices[0].WouldStop != 6 {
		t.Errorf("enforce split = %+v", res)
	}
	_ = store.ReplayWindow
}
