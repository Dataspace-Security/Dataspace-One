package rollout_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// --- Ring assignment ------------------------------------------------------

// TestRingDistributionMatchesItsCutoffs is the property the whole scheme rests
// on. If the canary ring is really 8% of the fleet, "canary" is a word rather
// than a blast radius.
func TestRingDistributionMatchesItsCutoffs(t *testing.T) {
	const fleet = 200_000
	counts := map[int16]int{}
	for i := 0; i < fleet; i++ {
		counts[store.RingFor(uuid.New())]++
	}

	// Derived rings only: nothing lands in internal by hash, because the pilot
	// group is chosen by a person.
	if counts[store.RingInternal] != 0 {
		t.Errorf("internal ring got %d devices by hash; it must be pinned only", counts[store.RingInternal])
	}

	want := []struct {
		ring  int16
		share float64
	}{
		{store.RingCanary, 0.01},
		{store.RingEarly, 0.09},
		{store.RingBroad, 0.40},
		{store.RingGeneral, 0.50},
	}
	for _, w := range want {
		got := float64(counts[w.ring]) / fleet
		// A 10% relative tolerance is far wider than sampling error at this
		// fleet size and far narrower than any real mistake in the cutoffs.
		if got < w.share*0.9 || got > w.share*1.1 {
			t.Errorf("ring %d holds %.2f%% of the fleet, want about %.2f%%",
				w.ring, got*100, w.share*100)
		}
	}
}

// TestRingIsStableForTheSameDevice is why a canary means anything. A ring
// membership that reshuffles per release turns a clean canary into a coin flip.
func TestRingIsStableForTheSameDevice(t *testing.T) {
	id := uuid.New()
	first := store.RingFor(id)
	for i := 0; i < 100; i++ {
		if got := store.RingFor(id); got != first {
			t.Fatalf("ring for the same device changed: %d then %d", first, got)
		}
	}
}

// --- Staged delivery ------------------------------------------------------

type harness struct {
	env    *storetest.Env
	db     *store.DB
	svc    *rollout.Service
	bundle *bundle.Service
	tenant store.Tenant
	now    time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}

	h := &harness{
		env: env, db: env.DB,
		tenant: env.NewTenant(t, "alpha-bank"),
		now:    time.Now().UTC(),
	}
	h.bundle = bundle.New(env.DB, sealer, func() time.Time { return h.now })
	h.svc = rollout.New(env.DB, func() time.Time { return h.now })
	return h
}

// publish compiles and publishes a bundle, which also starts its rollout.
func (h *harness) publish(t *testing.T) store.Bundle {
	t.Helper()
	ctx := context.Background()

	p, err := h.db.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "usb-" + uuid.NewString()[:8],
		Enabled: true, Severity: "high", EvalOrder: 10,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	doc := policy.PolicyDocument{
		Match:  policy.Condition{All: []policy.Condition{{Channel: []policy.Channel{policy.USB}}}},
		Action: policy.Action{Verdict: policy.Block},
	}
	if _, err := h.db.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish version: %v", err)
	}

	record, err := h.bundle.Publish(ctx, h.tenant.ID, nil, nil)
	if err != nil {
		t.Fatalf("publish bundle: %v", err)
	}
	return record
}

// device enrolls a machine and pins it to a ring, so a test can put a device
// where it needs one rather than hunting for a uuid that hashes there.
func (h *harness) device(t *testing.T, name string, ring int16) store.Device {
	t.Helper()
	ctx := context.Background()

	d, err := h.db.EnrollDevice(ctx, store.Device{
		TenantID: h.tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := h.db.PinDeviceRing(ctx, h.tenant.ID, d.ID, ring); err != nil {
		t.Fatalf("pin %s to ring %d: %v", name, ring, err)
	}
	d.RolloutRing = ring
	return d
}

// TestEnrollmentAssignsTheDerivedRing checks the assignment actually happens on
// the enrollment path rather than only in a backfill nobody runs.
func TestEnrollmentAssignsTheDerivedRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	d, err := h.db.EnrollDevice(ctx, store.Device{
		TenantID: h.tenant.ID, MachineID: "machine-1", Hostname: "laptop-1", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	stored, err := h.db.DeviceRing(ctx, h.tenant.ID, d.ID)
	if err != nil {
		t.Fatalf("read ring: %v", err)
	}
	if want := store.RingFor(d.ID); stored != want {
		t.Errorf("stored ring %d, want the derived ring %d", stored, want)
	}
	if d.RolloutRing != stored {
		t.Errorf("EnrollDevice returned ring %d but stored %d", d.RolloutRing, stored)
	}
}

// TestPinnedRingSurvivesReenrollment protects the pilot group from a reinstall.
func TestPinnedRingSurvivesReenrollment(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	d := h.device(t, "pilot-1", store.RingInternal)

	again, err := h.db.EnrollDevice(ctx, store.Device{
		TenantID: h.tenant.ID, MachineID: "pilot-1", Hostname: "pilot-1", OS: "windows",
	})
	if err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	if again.ID != d.ID {
		t.Fatalf("re-enrollment created a second device record")
	}

	ring, err := h.db.DeviceRing(ctx, h.tenant.ID, d.ID)
	if err != nil {
		t.Fatalf("read ring: %v", err)
	}
	if ring != store.RingInternal {
		t.Errorf("pinned device fell back to ring %d after re-enrolling", ring)
	}
}

// TestBundleReachesRingsInOrder is the requirement in ADR-0004 §3: a publish
// must not be visible to the whole fleet at once.
func TestBundleReachesRingsInOrder(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	record := h.publish(t)

	// Ring 0 has it immediately; every wider ring does not.
	for ring := int16(store.RingInternal); ring <= store.MaxRing; ring++ {
		got, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, ring)
		switch {
		case ring == store.RingInternal:
			if err != nil {
				t.Fatalf("internal ring should have the bundle: %v", err)
			}
			if got.Version != record.Version {
				t.Errorf("internal ring got version %d, want %d", got.Version, record.Version)
			}
		default:
			if !errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("ring %d could already see a freshly published bundle (err=%v)", ring, err)
			}
		}
	}

	// Walk it out one ring at a time and check the frontier moves with it.
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	for target := int16(store.RingCanary); target <= store.MaxRing; target++ {
		if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, target-1, h.now); err != nil {
			t.Fatalf("advance to ring %d: %v", target, err)
		}
		if _, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, target); err != nil {
			t.Errorf("ring %d still cannot see the bundle after promotion: %v", target, err)
		}
		if target < store.MaxRing {
			if _, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, target+1); !errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("ring %d saw a bundle that has only reached ring %d", target+1, target)
			}
		}
	}
}

// TestRolloutCompletesAtTheLastRing checks the terminal state, so a finished
// rollout does not sit in 'rolling' forever and keep the promoter busy.
func TestRolloutCompletesAtTheLastRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	h.publish(t)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	for i := int16(0); i <= store.MaxRing; i++ {
		if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, i, h.now); err != nil {
			t.Fatalf("advance %d: %v", i, err)
		}
	}

	if _, err := h.db.ActiveRollout(ctx, h.tenant.ID); !errors.Is(err, store.ErrNoRollout) {
		t.Errorf("rollout is still active after passing the last ring (err=%v)", err)
	}
}

// --- Health gating --------------------------------------------------------

// heartbeat reports health for a device, as the agent would.
func (h *harness) heartbeat(t *testing.T, d store.Device, version int64, health store.DeviceHealth) {
	t.Helper()
	if err := h.db.Heartbeat(context.Background(), h.tenant.ID, d.ID, h.now, version, health); err != nil {
		t.Fatalf("heartbeat for %s: %v", d.Hostname, err)
	}
}

func (h *harness) assess(t *testing.T) rollout.Assessment {
	t.Helper()
	rl, err := h.db.ActiveRollout(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	a, err := h.svc.Assess(context.Background(), rl)
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	return a
}

// TestPromotionWaitsForTheSoak: a healthy ring still has to serve its time,
// because health that has not been reported yet is not health.
func TestPromotionWaitsForTheSoak(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	for i := 0; i < 5; i++ {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}

	a := h.assess(t)
	if a.Promote {
		t.Errorf("promoted before the soak elapsed: %s", a.Reason)
	}
	if a.Soaked {
		t.Errorf("assessment claims the ring soaked immediately")
	}

	h.now = h.now.Add(rollout.Soak + time.Minute)
	if a := h.assess(t); !a.Promote {
		t.Errorf("a healthy soaked ring was not promoted: %s", a.Reason)
	}
}

// TestCrashingRingHaltsTheRollout is the check that gives staging its value. A
// rollout that widens regardless of what the fleet reports is a schedule, not a
// safeguard.
func TestCrashingRingHaltsTheRollout(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)

	// Ten devices on the new bundle, two of them crashing: 20%, well over the
	// 5% limit.
	for i := 0; i < 10; i++ {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		health := store.DeviceHealth{}
		if i < 2 {
			health.Crashes = 3
		}
		h.heartbeat(t, d, record.Version, health)
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}

	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if a.Promote {
		t.Fatalf("promoted a ring where 20%% of devices crashed")
	}
	if a.Reason == "" {
		t.Errorf("a halt with no reason leaves an operator guessing")
	}

	if _, err := h.db.ActiveRollout(ctx, h.tenant.ID); !errors.Is(err, store.ErrNoRollout) {
		t.Errorf("rollout is still rolling after being halted (err=%v)", err)
	}

	// And the halted bundle stops moving: the wider rings never receive it.
	if _, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, store.RingGeneral); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("a halted bundle reached the general ring (err=%v)", err)
	}
}

// TestMemoryCeilingHaltsTheRollout covers the threshold customers notice first.
func TestMemoryCeilingHaltsTheRollout(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	for i := 0; i < 5; i++ {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		health := store.DeviceHealth{RSSBytes: 100 << 20}
		if i == 0 {
			health.RSSBytes = 400 << 20
		}
		h.heartbeat(t, d, record.Version, health)
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	if a := h.assess(t); a.Promote {
		t.Errorf("promoted despite an agent at 400 MB: %s", a.Reason)
	}
}

// TestTheReportingFloorDecidesWhetherARingWidensOnItsOwn: a soaked ring
// widens on its own only once two or more of its devices have reported on the
// bundle. None, or one, and it waits for a person; it is not halted.
func TestTheReportingFloorDecidesWhetherARingWidensOnItsOwn(t *testing.T) {
	for _, c := range []struct {
		name      string
		reporting int
		promote   bool
	}{
		{"no devices", 0, false},
		{"one reporting device", 1, false},
		{"two reporting devices", 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			ctx := context.Background()
			record := h.publish(t)
			for i := 0; i < c.reporting; i++ {
				h.heartbeat(t, h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal), record.Version, store.DeviceHealth{})
			}
			h.now = h.now.Add(rollout.Soak + time.Minute)

			rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
			if err != nil {
				t.Fatal(err)
			}
			a, err := h.svc.Promote(ctx, rl)
			if err != nil {
				t.Fatal(err)
			}
			if a.Promote != c.promote || a.AwaitingDevices == c.promote {
				t.Fatalf("promote %v awaiting devices %v (%s), want promote %v",
					a.Promote, a.AwaitingDevices, a.Reason, c.promote)
			}
			if a.Health.ReportingOnVersion != c.reporting {
				t.Errorf("reporting on version = %d, want %d", a.Health.ReportingOnVersion, c.reporting)
			}
			after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := store.RingInternal
			if c.promote {
				want = store.RingCanary
			}
			if after.Status != "rolling" || after.Ring != int16(want) {
				t.Errorf("rollout is %s at ring %d, want rolling at %d", after.Status, after.Ring, want)
			}
			if !c.promote && !strings.Contains(a.Reason, "manual promote") {
				t.Errorf("reason %q does not tell the operator to promote by hand", a.Reason)
			}
		})
	}
}

// Devices in the ring that are still on the old bundle, or that took the new
// one and have not reported for hours, are not the evidence the floor counts.
func TestOnlyRecentReportsOnTheBundleCountTowardsTheFloor(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)
	h.heartbeat(t, h.device(t, "on-bundle", store.RingInternal), record.Version, store.DeviceHealth{})
	h.heartbeat(t, h.device(t, "old-bundle", store.RingInternal), record.Version-1, store.DeviceHealth{})
	dark := h.device(t, "went-dark", store.RingInternal)
	h.heartbeat(t, dark, record.Version, store.DeviceHealth{})

	// Three hours on, only one of them is still reporting.
	h.now = h.now.Add(3 * time.Hour)
	h.heartbeat(t, h.device(t, "on-bundle", store.RingInternal), record.Version, store.DeviceHealth{})
	h.heartbeat(t, h.device(t, "old-bundle", store.RingInternal), record.Version-1, store.DeviceHealth{})

	a := h.assess(t)
	if a.Promote || !a.AwaitingDevices || a.Health.ReportingOnVersion != 1 {
		t.Fatalf("promote %v awaiting %v reporting %d (%s): want one reporting device and a wait",
			a.Promote, a.AwaitingDevices, a.Health.ReportingOnVersion, a.Reason)
	}
}

// An emergency publish exists to reach a fleet now and has no soak; the floor
// would stop it at an empty pilot ring, so it does not apply.
func TestAnEmergencyRolloutIsNotHeldByTheReportingFloor(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	rl.Speed = rollout.SpeedEmergency
	zero := 0
	rl.SoakSeconds = &zero
	h.now = rl.RingEnteredAt.Add(time.Second)
	a, err := h.svc.Assess(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || a.AwaitingDevices {
		t.Fatalf("emergency with an empty ring: promote %v awaiting %v (%s)", a.Promote, a.AwaitingDevices, a.Reason)
	}
}

// TestOverrideRefreshDoesNotWidenAHeldRing: a watchlist or stricter-on-repeat
// change re-signs the bundle under a NEW version while the ring clock and the
// hold are carried forward (internal/server/store.RecordOverrideRefresh). The
// new version has no health or impact evidence yet -- nothing has reported on
// it -- so the "too few devices to judge" branch is exactly what would widen
// the ring on soak time alone, wiping out the person's hold. It must not.
func TestOverrideRefreshDoesNotWidenAHeldRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)

	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	// Move the rollout out of the pilot ring and hold it where it stands, the
	// way the impact gate would. AdvanceRollout guards on the ring the caller
	// read (the replica-skip fix), so pass the one ActiveRollout just returned.
	if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, rl.Ring, h.now); err != nil {
		t.Fatalf("advance to canary: %v", err)
	}
	if _, err := h.db.HoldRollout(ctx, h.tenant.ID, rl.ID, "blocks at 4x the baseline rate", h.now); err != nil {
		t.Fatalf("hold: %v", err)
	}
	if rl, err = h.db.ActiveRollout(ctx, h.tenant.ID); err != nil || rl.HeldAt == nil || rl.Ring != store.RingCanary {
		t.Fatalf("held rollout = %+v (%v), want it held at the canary ring", rl, err)
	}

	// Two devices in that ring; they will report on the re-signed version.
	devA := h.device(t, "canary-a", store.RingCanary)
	devB := h.device(t, "canary-b", store.RingCanary)

	// The override refresh, as the bundle service records it: a re-signed
	// bundle at the next version, and the taking-over rollout row with the
	// ring clock AND the hold carried forward.
	key, err := h.db.ActiveSigningKey(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	reSigned, err := h.db.InsertBundleFunc(ctx, h.tenant.ID, nil, nil, key.ID, 0,
		func(version int64) ([]byte, []byte, error) { return []byte("{}"), []byte{}, nil })
	if err != nil {
		t.Fatalf("re-sign: %v", err)
	}
	if err := h.db.RecordOverrideRefresh(ctx, h.tenant.ID, nil, nil, &reSigned.ID, &rl, h.now); err != nil {
		t.Fatalf("record refresh: %v", err)
	}
	refreshed, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil || refreshed.BundleVersion != reSigned.Version || refreshed.HeldAt == nil {
		t.Fatalf("refreshed rollout = %+v (%v), want the re-signed version with the hold carried", refreshed, err)
	}

	// The two ring devices pick up the re-signed bundle. Nothing else reports
	// on it, so its health reads two devices: below the floor of three.
	h.heartbeat(t, devA, reSigned.Version, store.DeviceHealth{})
	h.heartbeat(t, devB, reSigned.Version, store.DeviceHealth{})
	h.now = h.now.Add(rollout.Soak + time.Minute) // well past the carried ring clock

	a, err := h.svc.Assess(ctx, refreshed)
	if err != nil {
		t.Fatalf("assess refreshed: %v", err)
	}
	if a.Promote {
		t.Fatalf("a held ring widened on soak time alone after an override refresh: %s", a.Reason)
	}
	if !a.Hold {
		t.Errorf("assessment = %+v: the carried hold must keep the ring held", a)
	}
}

// TestDevicesOnTheOldBundleDoNotCountAsEvidence. Their health says nothing
// about the new bundle, and counting them dilutes a real crash rate towards
// zero -- exactly when it matters.
func TestDevicesOnTheOldBundleDoNotCountAsEvidence(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	// Four crashing devices on the new bundle, ninety-six healthy ones still on
	// the old one. Counting everybody would read as a 4% crash rate and pass.
	for i := 0; i < 4; i++ {
		d := h.device(t, fmt.Sprintf("new-%d", i), store.RingInternal)
		h.heartbeat(t, d, record.Version, store.DeviceHealth{Crashes: 1})
	}
	for i := 0; i < 96; i++ {
		d := h.device(t, fmt.Sprintf("old-%d", i), store.RingInternal)
		h.heartbeat(t, d, record.Version-1, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	if a := h.assess(t); a.Promote {
		t.Errorf("promoted a bundle that crashed every device running it: %s", a.Reason)
	}
}

// TestAGroupsDevicesAreNotEvidenceForTheTenantWideRollout. Versions are
// numbered tenant-wide, so a device group's own bundle can carry a higher
// number than the tenant-wide one. Its devices never receive the tenant-wide
// bundle, and their health must not decide that rollout -- nor may the
// tenant-wide fleet's health hide a crashing group bundle.
func TestAGroupsDevicesAreNotEvidenceForTheTenantWideRollout(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tenantWide := h.publish(t)

	group, err := h.db.CreateDeviceGroup(ctx, h.tenant.ID, "branch-laptops")
	if err != nil {
		t.Fatal(err)
	}
	groupBundle, err := h.bundle.Publish(ctx, h.tenant.ID, &group.ID, nil)
	if err != nil {
		t.Fatalf("publish for the group: %v", err)
	}

	// The group's pilot devices run the group bundle, and all of them crash.
	for i := 0; i < 5; i++ {
		d, err := h.db.EnrollDevice(ctx, store.Device{
			TenantID: h.tenant.ID, DeviceGroupID: &group.ID,
			MachineID: fmt.Sprintf("branch-%d", i), Hostname: fmt.Sprintf("branch-%d", i), OS: "windows",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.db.PinDeviceRing(ctx, h.tenant.ID, d.ID, store.RingInternal); err != nil {
			t.Fatal(err)
		}
		h.heartbeat(t, d, groupBundle.Version, store.DeviceHealth{Crashes: 2})
	}
	// The tenant-wide pilots are healthy.
	for i := 0; i < 4; i++ {
		d := h.device(t, fmt.Sprintf("hq-%d", i), store.RingInternal)
		h.heartbeat(t, d, tenantWide.Version, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	rolling, err := h.db.ActiveRollouts(ctx, h.tenant.ID)
	if err != nil || len(rolling) != 2 {
		t.Fatalf("active rollouts = %d (%v), want the tenant-wide one and the group's", len(rolling), err)
	}
	for _, rl := range rolling {
		a, err := h.svc.Assess(ctx, rl)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case rl.DeviceGroupID == nil:
			if !a.Promote || a.Health.OnVersion != 4 {
				t.Errorf("tenant-wide rollout: promote=%v on_version=%d (%s); want promote on 4 healthy devices",
					a.Promote, a.Health.OnVersion, a.Reason)
			}
		default:
			if a.Promote || a.Health.OnVersion != 5 {
				t.Errorf("group rollout: promote=%v on_version=%d (%s); want a halt on 5 crashing devices",
					a.Promote, a.Health.OnVersion, a.Reason)
			}
		}
	}
}

// --- The kill switch ------------------------------------------------------

// TestKillSwitchIsOffByDefaultAndReversible. The recovery path has to be as
// short as the panic path, or nobody will use the switch.
func TestKillSwitchIsOffByDefaultAndReversible(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	state, err := h.db.Enforcement(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("read enforcement: %v", err)
	}
	if state.Disabled {
		t.Fatalf("a new tenant starts with enforcement disabled")
	}

	if err := h.db.SetEnforcement(ctx, h.tenant.ID, true, "payroll run", h.now); err != nil {
		t.Fatalf("disable: %v", err)
	}
	state, err = h.db.Enforcement(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("read enforcement: %v", err)
	}
	if !state.Disabled || state.Reason != "payroll run" {
		t.Errorf("switch reads back as %+v", state)
	}
	if state.DisabledAt == nil {
		t.Errorf("no timestamp recorded; an auditor needs to know when enforcement stopped")
	}

	if err := h.db.SetEnforcement(ctx, h.tenant.ID, false, "", h.now); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if state, _ := h.db.Enforcement(ctx, h.tenant.ID); state.Disabled {
		t.Errorf("enforcement stayed off after being re-enabled")
	}
}

// TestKillSwitchDoesNotCrossTenants. It is a per-tenant control; one customer
// pausing enforcement during a payroll run must not pause anyone else's.
func TestKillSwitchDoesNotCrossTenants(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	other := h.env.NewTenant(t, "beta-nbfc")

	if err := h.db.SetEnforcement(ctx, h.tenant.ID, true, "incident", h.now); err != nil {
		t.Fatalf("disable: %v", err)
	}
	state, err := h.db.Enforcement(ctx, other.ID)
	if err != nil {
		t.Fatalf("read other tenant: %v", err)
	}
	if state.Disabled {
		t.Errorf("one tenant's kill switch disabled enforcement for another")
	}
}

// TestRingNamesCarryNoCutoff: a ring's 1/10/50% figure is a cutoff on a hash
// of the device id, not its share of a fleet, so it is not part of the name
// every message and the console repeat. The console shows the real share.
func TestRingNamesCarryNoCutoff(t *testing.T) {
	want := map[int16]string{
		store.RingInternal: "pilot",
		store.RingCanary:   "canary",
		store.RingEarly:    "early",
		store.RingBroad:    "broad",
		store.RingGeneral:  "general",
	}
	for ring, name := range want {
		got := rollout.RingName(ring)
		if got != name {
			t.Errorf("RingName(%d) = %q, want %q", ring, got, name)
		}
		if strings.Contains(got, "%") {
			t.Errorf("RingName(%d) = %q carries a percentage", ring, got)
		}
	}
}

// --- Ring counts ----------------------------------------------------------

// TestRingCountsReportEveryRing, including the empty ones: "the canary ring is
// empty" and "the canary ring is fine" look identical otherwise.
func TestRingCountsReportEveryRing(t *testing.T) {
	h := newHarness(t)

	h.device(t, "pilot-1", store.RingInternal)
	h.device(t, "pilot-2", store.RingInternal)
	h.device(t, "wide-1", store.RingGeneral)

	counts, err := h.db.RingCounts(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("ring counts: %v", err)
	}
	if len(counts) != store.MaxRing+1 {
		t.Fatalf("got %d rings, want %d", len(counts), store.MaxRing+1)
	}
	if counts[store.RingInternal].Devices != 2 {
		t.Errorf("internal ring holds %d devices, want 2", counts[store.RingInternal].Devices)
	}
	if counts[store.RingInternal].Pinned != 2 {
		t.Errorf("internal ring reports %d pinned, want 2", counts[store.RingInternal].Pinned)
	}
	if counts[store.RingCanary].Devices != 0 {
		t.Errorf("canary ring holds %d devices, want 0", counts[store.RingCanary].Devices)
	}
}

// --- Enforcement gating ---------------------------------------------------

// enforcingDevice pins a device to a ring and puts it in enforce mode, which is
// what makes the shim gate apply to it at all.
func (h *harness) enforcingDevice(t *testing.T, name string, ring int16) store.Device {
	t.Helper()
	d := h.device(t, name, ring)
	conn := h.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`update devices set mode = 'enforce' where id = $1`, d.ID); err != nil {
		t.Fatalf("set enforce mode on %s: %v", name, err)
	}
	d.Mode = "enforce"
	return d
}

// A ring set to enforce whose shims are not attached has soaked without testing
// enforcement: nothing was blocked, so nothing could have gone wrong while
// blocking, and the clean crash and timeout rates prove nothing at all.
//
// This is the gate verdict.Server.ShimAttached was written for. Its comment has
// always said "it is a promotion gate"; the heartbeat handler dropped the value,
// so until the shim health was stored it was not one.
func TestARingThatCannotEnforceDoesNotPromote(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	for i := range 5 {
		d := h.enforcingDevice(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		// Healthy by every other measure: no crashes, no timeouts, modest memory.
		// The only thing wrong is that nothing is attached to enforce with.
		h.heartbeat(t, d, record.Version, store.DeviceHealth{ShimHealthy: false})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	a := h.assess(t)
	if a.Promote {
		t.Fatalf("a ring that blocked nothing was promoted: %s", a.Reason)
	}
	if !strings.Contains(a.Reason, "shim") {
		t.Fatalf("the reason does not name the cause: %s", a.Reason)
	}
	if a.Health.Enforcing != 5 || a.Health.Blocking != 0 {
		t.Fatalf("ring health enforcing=%d blocking=%d, want 5 and 0",
			a.Health.Enforcing, a.Health.Blocking)
	}
}

// And it promotes once the shims are there. The gate is a floor rather than a
// requirement of every device: a laptop that is off, or one whose driver is
// mid-install after a reboot, is ordinary and must not stall a fleet.
func TestARingWithMostShimsAttachedPromotes(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	for i := range 5 {
		d := h.enforcingDevice(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		// Four of five, which is the floor exactly.
		h.heartbeat(t, d, record.Version, store.DeviceHealth{ShimHealthy: i < 4})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	if a := h.assess(t); !a.Promote {
		t.Fatalf("a ring at the enforcement floor was held: %s", a.Reason)
	}
}

// A monitor-mode fleet correctly reports no shim, because it has no driver.
// Gating on it there would stall every rollout in the milestone the product is
// currently sold in.
func TestAMonitorModeRingIsNotGatedOnShims(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)

	for i := range 5 {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		h.heartbeat(t, d, record.Version, store.DeviceHealth{ShimHealthy: false})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	a := h.assess(t)
	if !a.Promote {
		t.Fatalf("a monitor-mode ring was gated on a shim it never had: %s", a.Reason)
	}
	if a.Health.Enforcing != 0 {
		t.Fatalf("enforcing=%d on a monitor-mode ring", a.Health.Enforcing)
	}
}

// An empty ring used to pass at once, so the first publish to a tenant with
// an empty pilot ring went everywhere in minutes. It now soaks, and then
// waits for a person: no device reported, so there is no evidence to widen on.
func TestAnEmptyRingDoesNotWidenOnItsOwn(t *testing.T) {
	h := newHarness(t)
	h.publish(t)

	a := h.assess(t)
	if a.Promote || a.Soaked {
		t.Fatalf("an empty pilot ring: promote=%v soaked=%v (%s), want it soaking", a.Promote, a.Soaked, a.Reason)
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	a = h.assess(t)
	if a.Promote || !a.AwaitingDevices || a.Hold {
		t.Fatalf("an empty soaked pilot ring: promote=%v awaiting=%v hold=%v (%s)", a.Promote, a.AwaitingDevices, a.Hold, a.Reason)
	}
}

// The promoter sees a fresh rollout at once (Run does not filter on the soak),
// and a soaked empty ring stays where it is, still rolling: waiting for
// devices is not a halt.
func TestThePromoterLeavesAnEmptyRingRollingWhereItIs(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)

	ready, err := h.db.RolloutsReadyToPromote(ctx, h.now.Add(time.Minute))
	if err != nil {
		t.Fatalf("rollouts ready: %v", err)
	}
	// The query is across every tenant, and the package shares a database.
	var mine []store.Rollout
	for _, r := range ready {
		if r.TenantID == h.tenant.ID {
			mine = append(mine, r)
		}
	}
	if len(mine) != 1 {
		t.Fatalf("the promoter sees %d of this tenant's rollouts, want the fresh one", len(mine))
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	a, err := h.svc.Promote(ctx, mine[0])
	if err != nil || a.Promote || !a.AwaitingDevices {
		t.Fatalf("promote = %+v, %v; want the empty ring left waiting", a, err)
	}
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	if rl.Ring != store.RingInternal || rl.Status != "rolling" {
		t.Errorf("the rollout is %s at ring %d, want rolling at the pilot ring", rl.Status, rl.Ring)
	}
}

// A device that lands in a ring the rollout has already passed just receives
// the bundle: the floor holds the frontier, not the rings behind it.
func TestADeviceLandingInAPassedRingReceivesTheBundle(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	for _, name := range []string{"pilot-1", "pilot-2"} {
		h.heartbeat(t, h.device(t, name, store.RingInternal), record.Version, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := h.svc.Promote(ctx, rl); err != nil || !a.Promote {
		t.Fatalf("promote = %+v, %v", a, err)
	}

	// A new machine joins the pilot ring after the rollout left it.
	late := h.device(t, "late-pilot", store.RingInternal)
	got, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, late.RolloutRing)
	if err != nil || got.Version != record.Version {
		t.Fatalf("a device in the passed pilot ring got version %d (%v), want %d", got.Version, err, record.Version)
	}
	// And the canary ring, where the rollout now waits with nobody in it,
	// has it too.
	if got, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, store.RingCanary); err != nil || got.Version != record.Version {
		t.Fatalf("the canary ring got version %d (%v), want %d", got.Version, err, record.Version)
	}
}

// --- The policy-impact gate ------------------------------------------------

// events records n events with a verdict from d under a bundle version.
func (h *harness) events(t *testing.T, d store.Device, version int64, verdict string, n int, at time.Time) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := h.db.IngestEvent(context.Background(), h.tenant.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: d.ID, OccurredAt: at.Add(time.Duration(i) * time.Second),
			Channel: "usb", Operation: "file_copy", Verdict: verdict, BundleVersion: version,
			ActorUser: "someone@bank.example",
		}, nil); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
}

// impactSetup publishes v1 and then v2, puts four healthy pilots on v2, and
// gives the ring a quiet week on v1 followed by blocks on v2 -- spike of
// them, or not. It returns the v2 rollout, soaked.
func impactSetup(t *testing.T, h *harness, spike int, speed string) store.Rollout {
	t.Helper()
	ctx := context.Background()
	v1 := h.publish(t)
	var devices []store.Device
	for i := 0; i < 4; i++ {
		devices = append(devices, h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal))
	}

	// Published at the chosen speed, the same way the API does.
	if _, err := h.db.CreatePolicy(ctx, store.Policy{TenantID: h.tenant.ID, Name: "second",
		Enabled: true, Severity: "high", EvalOrder: 20}); err != nil {
		t.Fatal(err)
	}
	v2, err := h.bundle.PublishWith(ctx, h.tenant.ID, nil, nil, "", rollout.RolloutOptionsFor(speed))
	if err != nil {
		t.Fatal(err)
	}
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil || rl.BundleVersion != v2.Version {
		t.Fatalf("active rollout = %+v (%v), want v%d", rl, err, v2.Version)
	}

	h.events(t, devices[0], v1.Version, "block", 1, rl.StartedAt.Add(-time.Hour))
	for _, d := range devices {
		h.heartbeat(t, d, v2.Version, store.DeviceHealth{})
	}
	h.events(t, devices[1], v2.Version, "block", spike, rl.RingEnteredAt.Add(time.Minute))
	h.now = rl.RingEnteredAt.Add(rollout.Soak + time.Minute)
	return rl
}

// A bundle that is perfectly healthy and blocks far more than the one before
// it is held for a person rather than widened -- or halted.
func TestABlockSpikeHoldsTheRolloutForAPerson(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	rl := impactSetup(t, h, 25, rollout.SpeedStandard)

	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.Hold {
		t.Fatalf("assessment = promote %v hold %v (%s), want a hold", a.Promote, a.Hold, a.Reason)
	}
	if a.Impact == nil || !a.Impact.Checked {
		t.Fatalf("impact = %+v, want it checked", a.Impact)
	}
	if !a.Impact.Metrics[0].Tripped || a.Impact.Metrics[0].Count != 25 {
		t.Errorf("blocks metric = %+v, want 25 and tripped", a.Impact.Metrics[0])
	}

	// Still rolling, and marked held, once.
	held, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if held.Status != "rolling" || held.HeldAt == nil || held.HeldReason == nil {
		t.Errorf("rollout after a hold = %+v, want rolling and held", held)
	}
	if again, _ := h.db.HoldRollout(ctx, h.tenant.ID, rl.ID, "again", h.now); again {
		t.Error("a second hold of a held rollout reported itself as new")
	}
}

func TestAFewBlocksDoNotHoldARollout(t *testing.T) {
	h := newHarness(t)
	rl := impactSetup(t, h, rollout.MinImpactBlocks-1, rollout.SpeedStandard)
	a, err := h.svc.Assess(context.Background(), rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || a.Hold {
		t.Errorf("assessment = promote %v hold %v (%s), want promote: below the floor", a.Promote, a.Hold, a.Reason)
	}
}

func TestAnEmergencyRolloutSkipsTheImpactGateAndTheSoak(t *testing.T) {
	h := newHarness(t)
	rl := impactSetup(t, h, 25, rollout.SpeedEmergency)
	h.now = rl.RingEnteredAt.Add(time.Second)
	a, err := h.svc.Assess(context.Background(), rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || a.Hold || !a.Soaked {
		t.Errorf("emergency assessment = promote %v hold %v soaked %v (%s)", a.Promote, a.Hold, a.Soaked, a.Reason)
	}
}

func TestACautiousRolloutWaitsForAPersonEvenWhenEveryGatePasses(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	rl := impactSetup(t, h, 0, rollout.SpeedCautious)
	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || !a.AwaitingApproval {
		t.Fatalf("cautious assessment = promote %v awaiting %v (%s)", a.Promote, a.AwaitingApproval, a.Reason)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ring != rl.Ring {
		t.Errorf("the promoter widened a cautious rollout to ring %d", after.Ring)
	}
}

// --- Promotion windows -----------------------------------------------------

// closedWindow is a promotion window that is shut at h.now: every day but
// today.
func (h *harness) closedWindow(t *testing.T) {
	t.Helper()
	today := (int(h.now.UTC().Weekday()) + 6) % 7
	w := store.DefaultRolloutWindow()
	w.Enabled, w.Days = true, 0b1111111&^(1<<today)
	if err := h.db.SetRolloutWindow(context.Background(), h.tenant.ID, w, nil); err != nil {
		t.Fatal(err)
	}
}

// A ring that has passed every gate waits for the window rather than
// widening at three in the morning -- and waiting is not a halt.
func TestAClosedWindowHoldsPromotionWithoutHalting(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	// Two reporting devices: the floor for widening on its own.
	for _, name := range []string{"pilot-1", "pilot-2"} {
		h.heartbeat(t, h.device(t, name, store.RingInternal), record.Version, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	h.closedWindow(t)

	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.OutsideWindow || a.WindowOpensAt == nil {
		t.Fatalf("assessment = promote %v outside %v opens %v (%s)", a.Promote, a.OutsideWindow, a.WindowOpensAt, a.Reason)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "rolling" || after.Ring != rl.Ring {
		t.Errorf("rollout after a closed window = %s at ring %d, want still rolling at %d", after.Status, after.Ring, rl.Ring)
	}
}

func TestAFreezeHoldsPromotionUntilItEnds(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	// Two reporting devices: the floor for widening on its own.
	var pilots []store.Device
	for _, name := range []string{"pilot-1", "pilot-2"} {
		d := h.device(t, name, store.RingInternal)
		pilots = append(pilots, d)
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)

	until := h.now.Add(48 * time.Hour)
	w := store.DefaultRolloutWindow()
	w.FreezeUntil, w.FreezeReason = &until, "quarter-end close"
	if err := h.db.SetRolloutWindow(ctx, h.tenant.ID, w, nil); err != nil {
		t.Fatal(err)
	}
	a := h.assess(t)
	if a.Promote || !a.Frozen {
		t.Fatalf("during a freeze: promote %v frozen %v (%s)", a.Promote, a.Frozen, a.Reason)
	}
	h.now = until.Add(time.Minute)
	// The devices kept reporting through the freeze; the floor counts recent
	// reports, so report again at the new clock.
	for _, d := range pilots {
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	if a := h.assess(t); !a.Promote {
		t.Errorf("after the freeze: %s", a.Reason)
	}
}

func TestAnEmergencyRolloutIgnoresTheWindow(t *testing.T) {
	h := newHarness(t)
	rl := impactSetup(t, h, 0, rollout.SpeedEmergency)
	h.closedWindow(t)
	a, err := h.svc.Assess(context.Background(), rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || a.OutsideWindow {
		t.Errorf("emergency in a closed window: promote %v outside %v (%s)", a.Promote, a.OutsideWindow, a.Reason)
	}
}

// --- Rings after the pilot -------------------------------------------------

// atRing moves the tenant's rollout to ring (without judging anything) and
// returns it as the promoter would read it.
func (h *harness) atRing(t *testing.T, ring int16) store.Rollout {
	t.Helper()
	ctx := context.Background()
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rl.Ring < ring {
		if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, rl.Ring, h.now); err != nil {
			t.Fatalf("advance from %d: %v", rl.Ring, err)
		}
		if rl, err = h.db.RolloutByID(ctx, h.tenant.ID, rl.ID); err != nil {
			t.Fatal(err)
		}
	}
	return rl
}

// A ring after the pilot with no devices in it is skipped at once, no soak
// and no person, and the skip is in the audit log naming the ring and the
// rollout.
func TestAnEmptyLaterRingIsSkippedAndAudited(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	rl := h.atRing(t, store.RingCanary)
	h.device(t, "early-1", store.RingEarly) // the next ring is not empty

	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || !a.Skipped || a.AwaitingDevices {
		t.Fatalf("an empty canary ring: %+v", a)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ring != store.RingEarly || after.Status != "rolling" {
		t.Fatalf("rollout is %s at ring %d, want rolling at early", after.Status, after.Ring)
	}
	rows, err := h.db.ListAuditEntries(ctx, h.tenant.ID, store.AuditFilter{Action: "rollout.ring_skipped"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rollout.ring_skipped rows = %d, want 1", len(rows))
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["reason"] != rollout.SkippedNoDevices || detail["ring_name"] != rollout.RingName(store.RingCanary) ||
		detail["rollout_id"] != rl.ID.String() || detail["bundle_version"] != float64(record.Version) ||
		rows[0].TargetID != rl.ID.String() {
		t.Errorf("audit row = %s %s %v", rows[0].TargetType, rows[0].TargetID, detail)
	}

	// The early ring has a device that has not reported: it soaks and waits.
	a, err = h.svc.Promote(ctx, after)
	if err != nil || a.Promote || a.Skipped {
		t.Fatalf("a non-empty early ring: %+v %v", a, err)
	}
}

// A ring after the pilot needs only as many reports as it has devices: a
// one-device ring widens on its own once that device has reported.
func TestAOneDeviceLaterRingAdvancesOnOneReport(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	rl := h.atRing(t, store.RingCanary)
	only := h.device(t, "canary-1", store.RingCanary)
	h.now = h.now.Add(rollout.Soak + time.Minute)

	a, err := h.svc.Assess(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.AwaitingDevices || a.ReportingNeeded != 1 {
		t.Fatalf("one silent device: %+v", a)
	}
	h.heartbeat(t, only, record.Version, store.DeviceHealth{})
	if a, err = h.svc.Promote(ctx, rl); err != nil || !a.Promote || a.AwaitingDevices {
		t.Fatalf("one reporting device: %+v %v", a, err)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil || after.Ring != store.RingEarly {
		t.Fatalf("rollout at ring %d (%v), want early", after.Ring, err)
	}
}

// The pilot ring is unchanged: one device, even reporting, is not enough.
func TestAOneDevicePilotRingStillWaits(t *testing.T) {
	h := newHarness(t)
	record := h.publish(t)
	h.heartbeat(t, h.device(t, "pilot-1", store.RingInternal), record.Version, store.DeviceHealth{})
	h.now = h.now.Add(rollout.Soak + time.Minute)
	a := h.assess(t)
	if a.Promote || !a.AwaitingDevices || a.Skipped || a.ReportingNeeded != rollout.MinReportingForAutoPromote {
		t.Fatalf("a one-device pilot ring: %+v", a)
	}
}

// Promote through every remaining ring: from the canary ring to general in
// one action, past unsoaked and empty rings; refused at the pilot.
func TestPromoteThroughRingsWalksToTheLastRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)
	rl := h.atRing(t, store.RingInternal)
	if _, _, err := h.svc.PromoteThroughRings(ctx, h.tenant.ID, rl.ID); !errors.Is(err, rollout.ErrPilotNotPassed) {
		t.Fatalf("at the pilot ring: %v", err)
	}
	rl = h.atRing(t, store.RingCanary)
	walk, _, err := h.svc.PromoteThroughRings(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if walk.Stopped || walk.Ring != store.MaxRing || len(walk.Steps) != store.MaxRing-store.RingCanary {
		t.Fatalf("walk = %+v", walk)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil || after.Ring != store.MaxRing || after.Status != "rolling" {
		t.Fatalf("rollout = %s at %d (%v), want rolling at general", after.Status, after.Ring, err)
	}
}

// It stops at the first ring a freeze holds, and says which.
func TestPromoteThroughRingsStopsAtAFrozenRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)
	rl := h.atRing(t, store.RingEarly)
	until := h.now.Add(48 * time.Hour)
	w := store.DefaultRolloutWindow()
	w.FreezeUntil, w.FreezeReason = &until, "quarter-end close"
	if err := h.db.SetRolloutWindow(ctx, h.tenant.ID, w, nil); err != nil {
		t.Fatal(err)
	}
	walk, _, err := h.svc.PromoteThroughRings(ctx, h.tenant.ID, rl.ID)
	if !errors.Is(err, rollout.ErrWalkBlocked) || !walk.Stopped || !walk.Frozen || len(walk.Steps) != 0 ||
		!strings.Contains(walk.StopReason, rollout.RingName(store.RingEarly)) ||
		!strings.Contains(walk.StopReason, "quarter-end close") {
		t.Fatalf("walk during a freeze = %+v, %v", walk, err)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil || after.Ring != store.RingEarly {
		t.Fatalf("rollout at ring %d (%v), want still at early", after.Ring, err)
	}
}

// And at the first ring whose health check fails, even before its soak.
func TestPromoteThroughRingsStopsAtAnUnhealthyRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	rl := h.atRing(t, store.RingCanary)
	for i := range 3 {
		h.heartbeat(t, h.device(t, fmt.Sprintf("canary-%d", i), store.RingCanary), record.Version,
			store.DeviceHealth{Crashes: 2})
	}
	walk, _, err := h.svc.PromoteThroughRings(ctx, h.tenant.ID, rl.ID)
	if !errors.Is(err, rollout.ErrWalkBlocked) || !strings.Contains(walk.StopReason, "crashed") ||
		!strings.Contains(walk.StopReason, rollout.RingName(store.RingCanary)) {
		t.Fatalf("walk over a crashing ring = %+v, %v", walk, err)
	}
}
