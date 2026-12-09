package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// 0403: the heartbeat's loss counters are stored as sent (assigned, so an
// agent restart resets them) and read back for the coverage derivation. A
// negative counter is stored as zero.
func TestHeartbeatStoresLossCounters(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "LOSSY-1")

	h := store.DeviceHealth{EvalErrors: 2, SpoolWriteFailures: 3, WatchOverflows: 4, VerdictFailOpen: 5, BrowserMissed: -6}
	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1, h); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	got, err := testDB.DeviceCoverageStates(ctx, tenant.ID, &device.ID)
	if err != nil || len(got) != 1 {
		t.Fatalf("read: %v %v", got, err)
	}
	c := got[0]
	if c.EvalErrors != 2 || c.SpoolWriteFailures != 3 || c.WatchOverflows != 4 || c.VerdictFailOpen != 5 || c.BrowserMissed != 0 {
		t.Fatalf("stored %+v", c)
	}

	// Restarted agent: counters start again from zero.
	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	got, _ = testDB.DeviceCoverageStates(ctx, tenant.ID, &device.ID)
	if got[0].VerdictFailOpen != 0 {
		t.Fatalf("after restart %+v", got[0])
	}
}

// 0404: a heartbeat from a copied identity is kept as a time; the original's
// later beats (flag false) do not clear it.
func TestHeartbeatKeepsIdentityCopyReport(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "clone")
	device := enrollTestDevice(t, tenant, "CLONE-1")
	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1, store.DeviceHealth{IdentityCopied: true}); err != nil {
		t.Fatal(err)
	}
	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	got, err := testDB.DeviceCoverageStates(ctx, tenant.ID, &device.ID)
	if err != nil || len(got) != 1 || got[0].IdentityCopyReportedAt == nil {
		t.Fatalf("copy report lost: %+v %v", got, err)
	}
}

// 0405: a goodbye is recorded with its reason and time, and the next ordinary
// beat clears it; the interval is kept when a beat omits it.
func TestHeartbeatRecordsAndClearsAGoodbye(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "presence")
	device := enrollTestDevice(t, tenant, "PRESENCE-1")
	read := func() store.DeviceCoverage {
		t.Helper()
		got, err := testDB.DeviceCoverageStates(ctx, tenant.ID, &device.ID)
		if err != nil || len(got) != 1 {
			t.Fatalf("read: %v %v", got, err)
		}
		return got[0]
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1,
		store.DeviceHealth{HeartbeatSeconds: 180, AnnouncesDeparture: true, Departing: "sleep",
			DecisionP95Ms: 42, DecisionSamples: 300}); err != nil {
		t.Fatal(err)
	}
	c := read()
	if c.DepartureReason != "sleep" || c.DepartedAt == nil || c.HeartbeatSeconds != 180 || !c.AnnouncesDeparture ||
		c.DecisionP95Ms != 42 || c.DecisionSamples != 300 {
		t.Fatalf("goodbye not stored: %+v", c)
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, device.ID, time.Now(), 1,
		store.DeviceHealth{AnnouncesDeparture: true, Departing: "nonsense"}); err != nil {
		t.Fatal(err)
	}
	c = read()
	if c.DepartureReason != "" || c.DepartedAt != nil {
		t.Fatalf("ordinary beat did not clear the goodbye: %+v", c)
	}
	if c.HeartbeatSeconds != 180 {
		t.Fatalf("interval lost on a beat without it: %d", c.HeartbeatSeconds)
	}
	if c.DecisionSamples != 0 || c.DecisionP95Ms != 0 {
		t.Fatalf("a beat with no samples kept the old latency: %+v", c)
	}
}
