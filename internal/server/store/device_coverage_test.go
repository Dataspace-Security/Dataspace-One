package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func coverageDevice(t *testing.T, tenant store.Tenant, name string, group *uuid.UUID) store.Device {
	t.Helper()
	d, err := testDB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows", Mode: "monitor",
		DeviceGroupID: group,
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	return d
}

// Every health fact the coverage derivation needs comes back from one read,
// including the two counters ListDevices never selected, and the browsers the
// software inventory lists.
func TestDeviceCoverageStatesCarriesHealthAndBrowsers(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-read")
	d := coverageDevice(t, tenant, "cov-laptop", nil)

	before, err := testDB.DeviceCoverageState(ctx, tenant.ID, d.ID)
	if err != nil {
		t.Fatalf("read before any heartbeat: %v", err)
	}
	if before.HealthReportedAt != nil || before.LastSeenAt != nil {
		t.Errorf("a device that never reported has a report time: %+v", before)
	}

	if err := testDB.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 3, store.DeviceHealth{
		Crashes: 2, VerdictTimeouts: 5, ExtensionOK: false, ShimHealthy: true,
		ContentVersion: 4, UserMode: true, InsecureTransport: true, SpoolDepth: 7,
		EventsDropped: 9, Mode: "enforce",
	}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if _, _, err := testDB.ReplaceSoftware(ctx, tenant.ID, d.ID, []store.IncomingSoftware{
		{Name: "Google Chrome", Version: "131"},
		{Name: "Microsoft Edge WebView2 Runtime", Version: "131"},
		{Name: "7-Zip", Version: "24"},
	}); err != nil {
		t.Fatalf("software: %v", err)
	}

	got, err := testDB.DeviceCoverageState(ctx, tenant.ID, d.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.HealthReportedAt == nil || got.Crashes != 2 || got.VerdictTimeouts != 5 ||
		!got.UserMode || !got.InsecureTransport || got.Mode != "enforce" || !got.ShimHealthy ||
		got.EventsDropped != 9 || got.BundleVersion != 3 || got.ContentVersion != 4 {
		t.Errorf("health not carried: %+v", got)
	}
	if got.SoftwareReportedAt == nil {
		t.Error("an inventory was reported and the read says none was")
	}
	// The SQL pre-filter keeps anything browser-shaped; the coverage package
	// throws out the runtimes. 7-Zip never gets this far.
	if !slices.Contains(got.Browsers, "Google Chrome") || slices.Contains(got.Browsers, "7-Zip") {
		t.Errorf("browsers = %v", got.Browsers)
	}
}

func TestDeviceCoverageStatesLeavesRetiredDevicesOutOfTheFleet(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-retired")
	keep := coverageDevice(t, tenant, "cov-keep", nil)
	gone := coverageDevice(t, tenant, "cov-gone", nil)
	if _, err := testDB.RetireDevice(ctx, tenant.ID, gone.ID, "stolen", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	fleet, err := testDB.DeviceCoverageStates(ctx, tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet) != 1 || fleet[0].ID != keep.ID {
		t.Fatalf("fleet = %+v, want only the live device", fleet)
	}
	// Asked for by id, a retired device is still answered, and says so.
	one, err := testDB.DeviceCoverageState(ctx, tenant.ID, gone.ID)
	if err != nil || !one.Retired {
		t.Fatalf("retired device by id = %+v, %v", one, err)
	}
}

func TestCoverageIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "coverage-a")
	b := newTenant(t, "coverage-b")
	da := coverageDevice(t, a, "cov-a", nil)
	coverageDevice(t, b, "cov-b", nil)

	if _, err := testDB.DeviceCoverageState(ctx, b.ID, da.ID); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("tenant B read tenant A's device: %v", err)
	}
	fleet, err := testDB.DeviceCoverageStates(ctx, b.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range fleet {
		if d.ID == da.ID {
			t.Fatal("tenant A's device in tenant B's fleet")
		}
	}

	if err := testDB.SetCoverageSettings(ctx, a.ID, 6, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	sb, err := testDB.CoverageSettings(ctx, b.ID)
	if err != nil || sb.SilentHours != store.DefaultSilentHours {
		t.Fatalf("tenant B's settings = %+v, %v; A's change leaked", sb, err)
	}

	now := time.Now()
	if err := testDB.SaveCoverageAlertStates(ctx, a.ID, []store.CoverageAlertState{
		{DeviceID: da.ID, Gaps: []string{"user_mode"}, GapSince: &now},
	}, now); err != nil {
		t.Fatal(err)
	}
	states, err := testDB.CoverageAlertStates(ctx, b.ID)
	if err != nil || len(states) != 0 {
		t.Fatalf("tenant B sees alert state %v, %v", states, err)
	}
	// Tenant B cannot claim tenant A's device either.
	claimed, err := testDB.ClaimCoverageAlerts(ctx, b.ID, []uuid.UUID{da.ID}, now, now.Add(-time.Hour), now)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("tenant B claimed %v, %v", claimed, err)
	}
}

func TestCoverageSettingsDefaultAndRange(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-settings")

	s, err := testDB.CoverageSettings(ctx, tenant.ID)
	if err != nil || s.SilentHours != 24 || s.UpdatedAt != nil {
		t.Fatalf("default = %+v, %v", s, err)
	}
	for _, bad := range []int{0, -1, 721} {
		if err := testDB.SetCoverageSettings(ctx, tenant.ID, bad, nil, time.Now()); !errors.Is(err, store.ErrSilentHoursRange) {
			t.Errorf("silent hours %d: err = %v", bad, err)
		}
	}
	if err := testDB.SetCoverageSettings(ctx, tenant.ID, 72, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := testDB.SetCoverageSettings(ctx, tenant.ID, 48, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err = testDB.CoverageSettings(ctx, tenant.ID)
	if err != nil || s.SilentHours != 48 || s.UpdatedAt == nil {
		t.Fatalf("after set = %+v, %v", s, err)
	}
}

// A claim is the one place a notice is decided, so it must hand each device to
// exactly one caller, wait for the gap to settle, and stay quiet afterwards.
func TestClaimCoverageAlertsSettlesAndClaimsOnce(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-claim")
	d := coverageDevice(t, tenant, "cov-claim", nil)
	clear := coverageDevice(t, tenant, "cov-clear", nil)

	t0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := testDB.SaveCoverageAlertStates(ctx, tenant.ID, []store.CoverageAlertState{
		{DeviceID: d.ID, Gaps: []string{"extension_missing", "user_mode"}, GapSince: &t0},
		{DeviceID: clear.ID, Gaps: nil},
	}, t0); err != nil {
		t.Fatal(err)
	}
	states, err := testDB.CoverageAlertStates(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := states[d.ID].Gaps; !slices.Equal(got, []string{"extension_missing", "user_mode"}) {
		t.Errorf("gaps round trip = %v", got)
	}
	if got := states[clear.ID]; len(got.Gaps) != 0 || got.GapSince != nil {
		t.Errorf("a device without gaps = %+v", got)
	}

	ids := []uuid.UUID{d.ID, clear.ID}
	// Not settled yet: the gap began after the settle cutoff.
	if got, _ := testDB.ClaimCoverageAlerts(ctx, tenant.ID, ids, t0.Add(-time.Minute), t0.Add(-24*time.Hour), t0); len(got) != 0 {
		t.Fatalf("claimed an unsettled gap: %v", got)
	}
	now := t0.Add(30 * time.Minute)
	got, err := testDB.ClaimCoverageAlerts(ctx, tenant.ID, ids, now.Add(-15*time.Minute), now.Add(-24*time.Hour), now)
	if err != nil || len(got) != 1 || got[0] != d.ID {
		t.Fatalf("first claim = %v, %v; want only the gapped device", got, err)
	}
	again, err := testDB.ClaimCoverageAlerts(ctx, tenant.ID, ids, now.Add(-15*time.Minute), now.Add(-24*time.Hour), now)
	if err != nil || len(again) != 0 {
		t.Fatalf("second claim = %v, %v; a device was notified twice", again, err)
	}

	// Saving new gaps does not reset the notified time.
	if err := testDB.SaveCoverageAlertStates(ctx, tenant.ID, []store.CoverageAlertState{
		{DeviceID: d.ID, Gaps: []string{"silent"}, GapSince: &t0},
	}, now); err != nil {
		t.Fatal(err)
	}
	states, _ = testDB.CoverageAlertStates(ctx, tenant.ID)
	if states[d.ID].NotifiedAt == nil {
		t.Error("saving gaps wiped the notified time")
	}
}

func TestTenantsWithLiveDevicesNamesTenantsOnce(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-tenants")
	coverageDevice(t, tenant, "cov-t1", nil)
	coverageDevice(t, tenant, "cov-t2", nil)

	ids, err := testDB.TenantsWithLiveDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, id := range ids {
		if id == tenant.ID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("tenant listed %d times", n)
	}
}

// The versions the device page compares come from the same fallbacks the
// bundle service applies when it serves a device: a group with no bundle of
// its own runs the tenant-wide one, and a ring a rollout has not reached keeps
// the last version that did.
func TestBundleVersionsForDeviceFollowsScopeAndRing(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "coverage-versions")
	group, err := testDB.CreateDeviceGroup(ctx, tenant.ID, "Finance")
	if err != nil {
		t.Fatal(err)
	}
	key, err := testDB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenant.ID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatal(err)
	}
	publish := func(gid *uuid.UUID) (store.Bundle, store.Rollout) {
		t.Helper()
		b, err := testDB.InsertBundleFunc(ctx, tenant.ID, gid, nil, key.ID, 1,
			func(version int64) ([]byte, []byte, error) {
				return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
			})
		if err != nil {
			t.Fatal(err)
		}
		r, err := testDB.CreateRollout(ctx, tenant.ID, b.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		return b, r
	}
	finish := func(r store.Rollout) {
		t.Helper()
		// expected is the ring the row holds; an advance from MaxRing completes it.
		for expected := r.Ring; expected <= store.MaxRing; expected++ {
			if _, err := testDB.AdvanceRollout(ctx, tenant.ID, r.ID, expected, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Nothing published: zeros.
	latest, due, inherited, err := testDB.BundleVersionsForDevice(ctx, tenant.ID, &group.ID, store.RingGeneral)
	if err != nil || latest != 0 || due != 0 || !inherited {
		t.Fatalf("empty = %d %d %v %v", latest, due, inherited, err)
	}

	tw, twRollout := publish(nil)
	finish(twRollout)
	// The group has no bundle: it inherits the tenant-wide one.
	latest, due, inherited, err = testDB.BundleVersionsForDevice(ctx, tenant.ID, &group.ID, store.RingGeneral)
	if err != nil || latest != tw.Version || due != tw.Version || !inherited {
		t.Fatalf("inherited = %d %d %v %v, want v%d", latest, due, inherited, err, tw.Version)
	}

	// The group gets its own bundle, still in the pilot ring: a general-ring
	// device keeps the tenant-wide version and is waiting.
	gb, _ := publish(&group.ID)
	latest, due, inherited, err = testDB.BundleVersionsForDevice(ctx, tenant.ID, &group.ID, store.RingGeneral)
	if err != nil || latest != gb.Version || due != tw.Version || inherited {
		t.Fatalf("waiting = latest %d due %d inherited %v %v", latest, due, inherited, err)
	}
	// A pilot-ring device already has it.
	_, due, _, _ = testDB.BundleVersionsForDevice(ctx, tenant.ID, &group.ID, store.RingInternal)
	if due != gb.Version {
		t.Fatalf("pilot due = %d, want %d", due, gb.Version)
	}

	// The manifest read never needs the payload when a manifest was recorded;
	// for this payload-only bundle it falls back to the payload.
	got, err := testDB.BundleManifestByVersion(ctx, tenant.ID, gb.Version)
	if err != nil || got.Version != gb.Version || got.DeviceGroupID == nil || len(got.Payload) == 0 {
		t.Fatalf("manifest read = %+v, %v", got, err)
	}
	if _, err := testDB.BundleManifestByVersion(ctx, newTenant(t, "coverage-versions-b").ID, gb.Version); err == nil {
		t.Fatal("another tenant read this tenant's bundle")
	}
}
