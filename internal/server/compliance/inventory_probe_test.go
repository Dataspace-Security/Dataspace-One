package compliance

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The inventory probes, against a real database.
//
// data_inventory_current asked "Is there a **current** inventory of sensitive
// data at rest?" and answered it by counting files: any number above zero was
// satisfied. So an inventory assembled once during a pilot and never refreshed
// evidenced "we know where our data is" indefinitely, while the files it named
// were moved, deleted and multiplied for a year.
//
// InventoryFreshness was declared for exactly that, with a comment saying so,
// and was referenced by nothing but its own declaration -- and
// devices.last_scan_at had been written since 0011 and read by nothing, so
// "which machines stopped scanning" was a question the control plane held the
// answer to and could not be asked.

type inventoryEnv struct {
	env    *storetest.Env
	db     *store.DB
	tenant store.Tenant
	now    time.Time
}

func inventoryFixture(t *testing.T) *inventoryEnv {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "inventoryprobe")
	return &inventoryEnv{
		env: env, db: env.DB,
		tenant: env.NewTenant(t, "alpha-inventoryprobe"),
		now:    time.Now(),
	}
}

func (f *inventoryEnv) clock() func() time.Time { return func() time.Time { return f.now } }

// device enrols a machine and sets when it last completed a scan. A nil scan
// time means it has never completed one.
func (f *inventoryEnv) device(t *testing.T, name string, lastScan *time.Time) store.Device {
	t.Helper()
	ctx := context.Background()
	d, err := f.db.EnrollDevice(ctx, store.Device{
		TenantID: f.tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if lastScan != nil {
		if _, err := f.env.AdminConn(t).Exec(ctx,
			`update devices set last_scan_at = $2 where id = $1`, d.ID, *lastScan); err != nil {
			t.Fatalf("set last_scan_at for %s: %v", name, err)
		}
	}
	return d
}

// finding puts one row in the inventory so the probe has something to date.
func (f *inventoryEnv) finding(t *testing.T, device store.Device) {
	t.Helper()
	if _, err := f.db.UpsertFindings(context.Background(), f.tenant.ID, "gen-1",
		[]store.IncomingFinding{{
			DeviceID: device.ID, Path: `C:\Users\priya\customers.xlsx`,
			SizeBytes: 4096, Label: "RESTRICTED",
			Matches:  json.RawMessage(`{"aadhaar":412}`),
			Datasets: json.RawMessage(`[]`),
		}}); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}
}

// --- Currency -------------------------------------------------------------

// The finding this work exists for: files on record, nothing scanned in months,
// and the probe said the inventory was current.
func TestAnInventoryNobodyHasRefreshedIsNotCurrent(t *testing.T) {
	f := inventoryFixture(t)
	old := f.now.Add(-90 * 24 * time.Hour)
	d := f.device(t, "laptop-1", &old)
	f.finding(t, d)

	probe := &dataInventoryCurrent{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: the inventory is ninety days old and the "+
			"control it evidences says 'current'", got.Status)
	}
	if !strings.Contains(got.Summary, "90 days ago") {
		t.Errorf("the summary does not say how stale it is: %q", got.Summary)
	}
}

func TestARecentlyRefreshedInventoryIsSatisfied(t *testing.T) {
	f := inventoryFixture(t)
	recent := f.now.Add(-2 * 24 * time.Hour)
	d := f.device(t, "laptop-1", &recent)
	f.finding(t, d)

	probe := &dataInventoryCurrent{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied (%s)", got.Status, got.Summary)
	}
}

// The threshold is a threshold.
func TestTheFreshnessLimitIsWhereTheControlTurns(t *testing.T) {
	for name, age := range map[string]time.Duration{
		"just inside":  InventoryFreshness - 24*time.Hour,
		"just outside": InventoryFreshness + 24*time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			f := inventoryFixture(t)
			at := f.now.Add(-age)
			d := f.device(t, "laptop-1", &at)
			f.finding(t, d)

			probe := &dataInventoryCurrent{f.db, f.clock()}
			got, err := probe.Run(context.Background(), f.tenant.ID)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			want := StatusSatisfied
			if name == "just outside" {
				want = StatusGap
			}
			if got.Status != want {
				t.Fatalf("%s: status = %q, want %q (%s)", name, got.Status, want, got.Summary)
			}
		})
	}
}

// No files at all is still the first thing to say, and it says it without
// needing a date.
func TestAnEmptyInventoryIsStillReportedFirst(t *testing.T) {
	f := inventoryFixture(t)
	f.device(t, "laptop-1", nil)

	probe := &dataInventoryCurrent{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap", got.Status)
	}
	if !strings.Contains(got.Summary, "has not reported any files") {
		t.Errorf("summary = %q", got.Summary)
	}
}

// --- Coverage -------------------------------------------------------------

// The partial failure the totals hide: discovery died on most of the fleet and
// the inventory still looks current, because the survivors keep refreshing it.
func TestDiscoveryThatDiedOnMostOfTheFleetIsReported(t *testing.T) {
	f := inventoryFixture(t)
	recent := f.now.Add(-time.Hour)
	old := f.now.Add(-90 * 24 * time.Hour)

	working := f.device(t, "still-scanning", &recent)
	f.finding(t, working)
	f.device(t, "stopped-1", &old)
	f.device(t, "stopped-2", &old)

	// The inventory itself is current, which is the point.
	current := &dataInventoryCurrent{f.db, f.clock()}
	if got, err := current.Run(context.Background(), f.tenant.ID); err != nil {
		t.Fatal(err)
	} else if got.Status != StatusSatisfied {
		t.Fatalf("the inventory reads %q; this test needs the case where it is "+
			"satisfied and coverage is not", got.Status)
	}

	probe := &discoveryRunning{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: two of three endpoints stopped scanning and "+
			"the inventory totals never said so", got.Status)
	}
	if got.Detail["stale"] != 2 {
		t.Errorf("stale = %v, want 2", got.Detail["stale"])
	}
	names, _ := got.Detail["stale_names"].([]string)
	if len(names) != 2 {
		t.Errorf("stale_names = %v, want both machines", names)
	}
}

// A machine that has never scanned is not counted against the fleet. Discovery
// is an agent setting the control plane cannot see, so "never" may be "switched
// off on purpose" -- and a gap the tenant cannot close is one they learn to
// dismiss.
func TestAMachineThatNeverScannedIsNotTreatedAsAFailure(t *testing.T) {
	f := inventoryFixture(t)
	recent := f.now.Add(-time.Hour)
	f.device(t, "scanning", &recent)
	f.device(t, "never-scanned", nil)

	probe := &discoveryRunning{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied: a machine that never scanned may be one "+
			"deliberately configured not to, which this control plane cannot see",
			got.Status)
	}
	if got.Detail["never_scanned"] != 1 {
		t.Errorf("never_scanned = %v, want 1 — it should still be reported, just not "+
			"counted as a failure", got.Detail["never_scanned"])
	}
}

// A fleet where nothing has ever scanned is neither satisfied nor a gap: the
// probe cannot tell "switched off" from "never worked", and says so rather than
// picking one.
func TestAFleetThatHasNeverScannedIsReportedAsManual(t *testing.T) {
	f := inventoryFixture(t)
	f.device(t, "a", nil)
	f.device(t, "b", nil)

	probe := &discoveryRunning{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusManual {
		t.Fatalf("status = %q, want manual: discovery may be switched off for this "+
			"tenant, and that is a setting on the endpoint", got.Status)
	}
	if !strings.Contains(got.Summary, "switched off") {
		t.Errorf("the summary does not explain why it cannot decide: %q", got.Summary)
	}
}

func TestAFleetThatIsAllScanningIsSatisfied(t *testing.T) {
	f := inventoryFixture(t)
	recent := f.now.Add(-time.Hour)
	f.device(t, "a", &recent)
	f.device(t, "b", &recent)

	probe := &discoveryRunning{f.db, f.clock()}
	got, err := probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied (%s)", got.Status, got.Summary)
	}
}
