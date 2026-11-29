package bundle_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (h *harness) adaptive(t *testing.T, watch, repeat bool) {
	t.Helper()
	if err := h.env.DB.SetAdaptiveSettings(context.Background(), h.tenant.ID, store.AdaptiveSettings{
		WatchlistEnabled: watch, StrictRepeatEnabled: repeat, StrictRepeatThreshold: 3,
	}, nil, time.Now()); err != nil {
		t.Fatalf("adaptive settings: %v", err)
	}
}

// completeRollout drives a scope's rolling rollout through every ring.
func (h *harness) completeRollout(t *testing.T, groupID *uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	r, err := h.env.DB.RollingInScope(ctx, h.tenant.ID, groupID)
	if err != nil {
		t.Fatalf("rolling in scope: %v", err)
	}
	// expected is the ring the row holds; an advance from MaxRing completes it.
	for expected := r.Ring; expected <= store.MaxRing; expected++ {
		if _, err := h.env.DB.AdvanceRollout(ctx, h.tenant.ID, r.ID, expected, time.Now()); err != nil {
			t.Fatalf("advance from ring %d: %v", expected, err)
		}
	}
}

// served returns the verified bundle a device in ring would be given.
func (h *harness) served(t *testing.T, groupID *uuid.UUID, ring int16) *policy.Bundle {
	t.Helper()
	signed, err := h.svc.LatestForRing(context.Background(), h.tenant.ID, groupID, ring)
	if err != nil {
		t.Fatalf("latest for ring %d: %v", ring, err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return b
}

func (h *harness) device(t *testing.T, name string, group *uuid.UUID) store.Device {
	t.Helper()
	d, err := h.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: h.tenant.ID, MachineID: name, Hostname: name, OS: "windows", Mode: "monitor",
		DeviceGroupID: group,
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return d
}

func (h *harness) escalate(t *testing.T, policyID uuid.UUID, user string) store.Escalation {
	t.Helper()
	e, opened, err := h.env.DB.OpenEscalation(context.Background(), h.tenant.ID,
		store.RepeatCandidate{PolicyID: policyID, ActorUser: user, Count: 3}, time.Now())
	if err != nil || !opened {
		t.Fatalf("open escalation: opened=%v err=%v", opened, err)
	}
	return e
}

func overrideFor(b *policy.Bundle, policyID string) *policy.Override {
	for i := range b.Overrides {
		if b.Overrides[i].PolicyID == policyID {
			return &b.Overrides[i]
		}
	}
	return nil
}

// Off by default: a watch and a block that exist while their switches are
// off reach no bundle.
func TestOverridesAreOffByDefault(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	group, _ := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "notice")
	h.device(t, "leaver-1", &group.ID)
	if _, err := h.env.DB.CreateWatch(ctx, h.tenant.ID, store.Watch{
		DeviceGroupID: group.ID, Rules: []store.WatchRule{{PolicyID: p.ID, Verdict: "block"}},
		Until: time.Now().Add(30 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	h.escalate(t, p.ID, "samiran@bank.example")

	h.publish(t, nil)
	h.publish(t, &group.ID)
	for _, scope := range []*uuid.UUID{nil, &group.ID} {
		if b := h.served(t, scope, store.RingInternal); len(b.Overrides) != 0 {
			t.Errorf("scope %v carries overrides with both switches off: %+v", scope, b.Overrides)
		}
	}
}

// A watch rides the watched group's own bundle unscoped and the tenant-wide
// bundle scoped to the group's devices; a block rides every scope for its
// user. Both carry their expiry.
func TestPublishCarriesOverridesPerScope(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, true, true)
	p := h.addPolicy(t, "warn-usb", 100, policy.Warn)
	group, _ := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "notice")
	empty, _ := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "empty")
	leaver := h.device(t, "leaver-1", &group.ID)
	until := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	w, err := h.env.DB.CreateWatch(ctx, h.tenant.ID, store.Watch{
		DeviceGroupID: group.ID, Label: "Notice period",
		Rules: []store.WatchRule{{PolicyID: p.ID, Verdict: "block"}}, Until: until,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.CreateWatch(ctx, h.tenant.ID, store.Watch{
		DeviceGroupID: empty.ID, Rules: []store.WatchRule{{PolicyID: p.ID, Verdict: "block"}}, Until: until,
	}); err != nil {
		t.Fatal(err)
	}
	esc := h.escalate(t, p.ID, "samiran@bank.example")

	h.publish(t, nil)
	h.publish(t, &group.ID)

	own := h.served(t, &group.ID, store.RingInternal)
	var watchOwn, repeatOwn *policy.Override
	for i, o := range own.Overrides {
		switch o.ID {
		case w.ID.String():
			watchOwn = &own.Overrides[i]
		case esc.ID.String():
			repeatOwn = &own.Overrides[i]
		}
	}
	if watchOwn == nil || len(watchOwn.Devices) != 0 || watchOwn.Verdict != policy.Block ||
		!watchOwn.Expires.Equal(until) || watchOwn.Kind != policy.OverrideWatchlist {
		t.Errorf("group bundle watch override = %+v", watchOwn)
	}
	if repeatOwn == nil || len(repeatOwn.Users) != 1 || repeatOwn.Users[0] != "samiran@bank.example" ||
		repeatOwn.Verdict != policy.Block || repeatOwn.Kind != policy.OverrideRepeat {
		t.Errorf("group bundle repeat override = %+v", repeatOwn)
	}
	if len(own.Overrides) != 2 {
		t.Errorf("group bundle carries %d overrides, want the watch and the block", len(own.Overrides))
	}

	wide := h.served(t, nil, store.RingInternal)
	var watchWide *policy.Override
	for i, o := range wide.Overrides {
		if o.ID == w.ID.String() {
			watchWide = &wide.Overrides[i]
		}
		// A group with no devices must contribute nothing: an empty device
		// list would mean every device.
		if o.Kind == policy.OverrideWatchlist && len(o.Devices) == 0 {
			t.Errorf("tenant-wide bundle carries an unscoped watch override: %+v", o)
		}
	}
	if watchWide == nil || len(watchWide.Devices) != 1 || watchWide.Devices[0] != leaver.ID.String() {
		t.Errorf("tenant-wide watch override = %+v, want it scoped to the group's device", watchWide)
	}

	// End to end on the evaluator: the leaver's device is blocked, another
	// device holding the tenant-wide bundle only warned.
	in := policy.Input{
		At: time.Now(), Channel: policy.USB, Counts: map[string]int{"aadhaar": 1},
		Confidence: map[string]float64{"aadhaar": 0.95}, User: "someone@bank.example",
		DeviceID: leaver.ID.String(),
	}
	if d := policy.Evaluate(wide, in); d.Verdict != policy.Block {
		t.Errorf("watched device on the tenant-wide bundle: %q, want block", d.Verdict)
	}
	in.DeviceID = uuid.NewString()
	if d := policy.Evaluate(wide, in); d.Verdict != policy.Warn {
		t.Errorf("unwatched device: %q, want warn", d.Verdict)
	}
}

// With no rollout in flight, a refresh re-signs the live content with the new
// overrides, records it complete so every ring gets it at once, ships nothing
// unpublished, and is idempotent.
func TestRefreshReachesEveryRingWithoutShippingDrafts(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, false, true)
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	live := h.publish(t, nil)
	h.completeRollout(t, nil)

	// An edit made after the publish: a refresh must not ship it.
	h.addPolicy(t, "draft-only", 200, policy.Block)

	esc := h.escalate(t, p.ID, "samiran@bank.example")
	res, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(res.Versions) != 1 || res.Versions[0] <= live.Version {
		t.Fatalf("refresh signed %v, want one newer bundle", res.Versions)
	}

	for _, ring := range []int16{store.RingInternal, store.RingGeneral} {
		b := h.served(t, nil, ring)
		if b.Version != res.Versions[0] {
			t.Errorf("ring %d is served v%d, want the refreshed v%d", ring, b.Version, res.Versions[0])
		}
		if len(b.Policies) != 1 || b.Policies[0].ID != p.ID.String() {
			t.Errorf("ring %d: refreshed bundle carries %d policies, want only the published one", ring, len(b.Policies))
		}
		if o := overrideFor(b, p.ID.String()); o == nil || o.ID != esc.ID.String() {
			t.Errorf("ring %d: override missing: %+v", ring, b.Overrides)
		}
	}

	again, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil || len(again.Versions) != 0 {
		t.Errorf("second refresh signed %v (err %v), want nothing", again.Versions, err)
	}

	// Lift: the next refresh drops it everywhere.
	if _, err := h.env.DB.LiftEscalation(ctx, h.tenant.ID, esc.ID, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.RefreshOverrides(ctx, h.tenant.ID); err != nil {
		t.Fatal(err)
	}
	if b := h.served(t, nil, store.RingGeneral); len(b.Overrides) != 0 {
		t.Errorf("after lift: %+v", b.Overrides)
	}
}

// With a rollout in flight, the complete content and the rolling content are
// both re-signed: reached rings keep the rolling content, the rest keep the
// complete content, both with the override, and the rollout keeps its place.
func TestRefreshKeepsAnInFlightRolloutWhereItWas(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, false, true)
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	h.publish(t, nil)
	h.completeRollout(t, nil)

	h.addPolicy(t, "second", 200, policy.Warn)
	h.publish(t, nil)
	before, err := h.env.DB.RollingInScope(ctx, h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.AdvanceRollout(ctx, h.tenant.ID, before.ID, before.Ring, time.Now()); err != nil {
		t.Fatal(err)
	}
	before, _ = h.env.DB.RollingInScope(ctx, h.tenant.ID, nil)

	h.escalate(t, p.ID, "samiran@bank.example")
	res, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(res.Versions) != 2 || res.Versions[0] >= res.Versions[1] {
		t.Fatalf("refresh signed %v, want the complete then the rolling content", res.Versions)
	}

	reached := h.served(t, nil, store.RingCanary)
	if len(reached.Policies) != 2 || reached.Version != res.Versions[1] || overrideFor(reached, p.ID.String()) == nil {
		t.Errorf("reached ring: v%d with %d policies, overrides %+v", reached.Version, len(reached.Policies), reached.Overrides)
	}
	rest := h.served(t, nil, store.RingGeneral)
	if len(rest.Policies) != 1 || rest.Version != res.Versions[0] || overrideFor(rest, p.ID.String()) == nil {
		t.Errorf("unreached ring: v%d with %d policies, overrides %+v", rest.Version, len(rest.Policies), rest.Overrides)
	}

	after, err := h.env.DB.RollingInScope(ctx, h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID == before.ID || after.Ring != before.Ring || !after.RingEnteredAt.Equal(before.RingEnteredAt) ||
		after.BundleVersion != res.Versions[1] || after.Speed != before.Speed {
		t.Errorf("rollout did not keep its place: before %+v after %+v", before, after)
	}
	old, err := h.env.DB.RolloutByID(ctx, h.tenant.ID, before.ID)
	if err != nil || old.Status != "superseded" {
		t.Errorf("replaced rollout status = %q (err %v), want superseded", old.Status, err)
	}
}

// A scope whose newest rollout was halted waits for a person; a refresh does
// not move its devices on.
func TestRefreshLeavesAHaltedScopeAlone(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, false, true)
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	h.publish(t, nil)
	h.completeRollout(t, nil)
	h.publish(t, nil)
	r, _ := h.env.DB.RollingInScope(ctx, h.tenant.ID, nil)
	if err := h.env.DB.HaltRollout(ctx, h.tenant.ID, r.ID, "bad"); err != nil {
		t.Fatal(err)
	}
	h.escalate(t, p.ID, "samiran@bank.example")
	res, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Versions) != 0 || len(res.Held) != 1 || res.Held[0] != "" {
		t.Errorf("result = %+v, want the tenant-wide scope held and nothing signed", res)
	}
}

// The re-signed payload differs from its source in the override list only.
func TestRefreshChangesOnlyTheOverrides(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, false, true)
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	src := h.publish(t, nil)
	h.completeRollout(t, nil)
	h.escalate(t, p.ID, "samiran@bank.example")
	res, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil || len(res.Bundles) != 1 {
		t.Fatalf("refresh: %v %+v", err, res)
	}
	var a, b map[string]json.RawMessage
	if err := json.Unmarshal(src.Payload, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(res.Bundles[0].Payload, &b); err != nil {
		t.Fatal(err)
	}
	for k, v := range a {
		if k == "version" || k == "compiled_at" {
			continue
		}
		if string(b[k]) != string(v) {
			t.Errorf("field %q changed in the refresh", k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok && k != "overrides" {
			t.Errorf("refresh added field %q", k)
		}
	}
}

// A superseded rollout still served at the rings it reached (one that reads
// "stopped widening") is re-signed too, between the complete and the rolling
// content: those rings keep its content with the override, rather than being
// moved back onto the complete content (round-5 fleet follow-up).
func TestRefreshKeepsAStoppedRolloutsRingsOnItsContent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.adaptive(t, false, true)
	p := h.addPolicy(t, "justify-usb", 100, policy.Justify)
	h.publish(t, nil)
	h.completeRollout(t, nil)

	// The second bundle reaches the broad ring, then a third is published
	// over it: the second stops widening, and broad keeps it.
	h.addPolicy(t, "second", 200, policy.Warn)
	h.publish(t, nil)
	second, err := h.env.DB.RollingInScope(ctx, h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for ring := second.Ring; ring < store.RingBroad; ring++ {
		if _, err := h.env.DB.AdvanceRollout(ctx, h.tenant.ID, second.ID, ring, time.Now()); err != nil {
			t.Fatalf("advance from ring %d: %v", ring, err)
		}
	}
	h.addPolicy(t, "third", 300, policy.Warn)
	h.publish(t, nil)
	if b := h.served(t, nil, store.RingBroad); len(b.Policies) != 2 {
		t.Fatalf("before the refresh broad runs %d policies, want the second bundle's 2", len(b.Policies))
	}

	h.escalate(t, p.ID, "samiran@bank.example")
	res, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(res.Versions) != 3 || res.Versions[0] >= res.Versions[1] || res.Versions[1] >= res.Versions[2] {
		t.Fatalf("refresh signed %v, want the complete, the stopped and the rolling content in that order", res.Versions)
	}
	for _, c := range []struct {
		ring     int16
		policies int
		version  int64
	}{
		{store.RingInternal, 3, res.Versions[2]},
		{store.RingCanary, 2, res.Versions[1]},
		{store.RingBroad, 2, res.Versions[1]},
		{store.RingGeneral, 1, res.Versions[0]},
	} {
		b := h.served(t, nil, c.ring)
		if len(b.Policies) != c.policies || b.Version != c.version || overrideFor(b, p.ID.String()) == nil {
			t.Errorf("ring %d: v%d with %d policies (want v%d with %d), overrides %+v",
				c.ring, b.Version, len(b.Policies), c.version, c.policies, b.Overrides)
		}
	}

	again, err := h.svc.RefreshOverrides(ctx, h.tenant.ID)
	if err != nil || len(again.Versions) != 0 {
		t.Errorf("second refresh signed %v (err %v), want nothing", again.Versions, err)
	}
}
