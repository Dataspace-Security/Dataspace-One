package rollout_test

// Per-ring gate settings (0182, GA29) and the move history (0181, GA28).
// The gate may only add care; every promotion safety check still runs.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func (h *harness) setGate(t *testing.T, ring int16, mode string, soak *int) {
	t.Helper()
	if err := h.db.SetRingGate(context.Background(), h.tenant.ID,
		store.RingGate{Ring: ring, Mode: mode, SoakSeconds: soak}, nil); err != nil {
		t.Fatalf("set gate: %v", err)
	}
}

// healthyPilot publishes and puts n reporting, healthy pilot devices on it.
func (h *harness) healthyPilot(t *testing.T, n int) store.Bundle {
	t.Helper()
	record := h.publish(t)
	for i := 0; i < n; i++ {
		h.heartbeat(t, h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal), record.Version, store.DeviceHealth{})
	}
	return record
}

func TestAManualGateMakesAStandardRolloutWaitForAPerson(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.healthyPilot(t, 3)
	h.setGate(t, store.RingInternal, store.GateManual, nil)
	h.now = h.now.Add(rollout.Soak + time.Minute)

	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.svc.Promote(ctx, rl)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || !a.AwaitingApproval {
		t.Fatalf("manual gate: promote %v awaiting %v (%s), want a pass waiting for a person", a.Promote, a.AwaitingApproval, a.Reason)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ring != store.RingInternal {
		t.Errorf("the promoter widened past a manual gate to ring %d", after.Ring)
	}
}

func TestAGateSoakLengthensTheRingsSoak(t *testing.T) {
	h := newHarness(t)
	h.healthyPilot(t, 3)
	twoHours := 2 * 3600
	h.setGate(t, store.RingInternal, store.GateAuto, &twoHours)

	h.now = h.now.Add(rollout.Soak + time.Minute)
	if a := h.assess(t); a.Soaked || a.Promote {
		t.Fatalf("soaked at 31 minutes under a 2 h gate: %s", a.Reason)
	}
	h.now = h.now.Add(2 * time.Hour)
	// The devices report again inside the floor's two-hour window.
	devs, err := h.db.ListDevices(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	rl, err := h.db.ActiveRollout(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		h.heartbeat(t, d, rl.BundleVersion, store.DeviceHealth{})
	}
	if a := h.assess(t); !a.Soaked || !a.Promote {
		t.Errorf("not promoted after the gate's 2 h: %s", a.Reason)
	}
}

func TestAGateCanNeverShortenTheSoak(t *testing.T) {
	short := 60
	r := store.Rollout{Speed: rollout.SpeedStandard, AutoPromote: true}
	got := rollout.ApplyRingGate(r, store.RingGate{Set: true, Mode: store.GateAuto, SoakSeconds: &short})
	if rollout.SoakFor(got) != rollout.Soak {
		t.Errorf("a 60 s gate soak gave %s, want the built-in %s", rollout.SoakFor(got), rollout.Soak)
	}
	// And "auto" never turns automatic promotion on for a Cautious rollout.
	c := store.Rollout{Speed: rollout.SpeedCautious, AutoPromote: false}
	if rollout.ApplyRingGate(c, store.RingGate{Set: true, Mode: store.GateAuto}).AutoPromote {
		t.Error("an auto gate made a Cautious rollout promote on its own")
	}
	// The store refuses one below the floor outright.
	h := newHarness(t)
	if err := h.db.SetRingGate(context.Background(), h.tenant.ID,
		store.RingGate{Ring: 0, Mode: store.GateAuto, SoakSeconds: &short}, nil); err == nil {
		t.Error("the store accepted a soak shorter than the built-in one")
	}
}

// A gate set to wait for a person does not stop the health check: a crashing
// ring is still halted.
func TestAManualGateStillHaltsACrashingRing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	for i := 0; i < 10; i++ {
		health := store.DeviceHealth{}
		if i < 2 {
			health.Crashes = 3
		}
		h.heartbeat(t, h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal), record.Version, health)
	}
	h.setGate(t, store.RingInternal, store.GateManual, nil)
	h.now = h.now.Add(rollout.Soak + time.Minute)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := h.svc.Promote(ctx, rl); err != nil || a.Promote {
		t.Fatalf("promote = %v, %v; want a halt", a, err)
	}
	after, err := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "halted" {
		t.Errorf("status = %s, want halted", after.Status)
	}
}

func TestAnEmergencyRolloutIsNotSlowedByGates(t *testing.T) {
	r := store.Rollout{Speed: rollout.SpeedEmergency, AutoPromote: true}
	soak := 86400
	got := rollout.ApplyRingGate(r, store.RingGate{Set: true, Mode: store.GateManual, SoakSeconds: &soak})
	if !got.AutoPromote || got.SoakSeconds != nil {
		t.Errorf("an emergency rollout was slowed by a gate: %+v", got)
	}
}

// The promoter's own promotion is in the history as automatic, with the
// device count of the ring it entered; the publish before it is there too.
func TestAnAutomaticPromotionIsRecordedAsAMove(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// Devices first, so the publish move counts the pilot ring's three.
	var pilots []store.Device
	for i := 0; i < 3; i++ {
		pilots = append(pilots, h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal))
	}
	h.device(t, "canary-1", store.RingCanary)
	record := h.publish(t)
	for _, d := range pilots {
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := h.svc.Promote(ctx, rl); err != nil || !a.Promote {
		t.Fatalf("promote = %v, %v", a, err)
	}
	moves, total, err := h.db.RolloutMoves(ctx, h.tenant.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("moves = %+v, want publish and promote", moves)
	}
	promote, publish := moves[0], moves[1]
	if promote.Kind != "promote" || !promote.Automatic || promote.ToRing != store.RingCanary || promote.Devices != 1 {
		t.Errorf("promote move = %+v", promote)
	}
	if publish.Kind != "publish" || publish.ToRing != store.RingInternal || publish.Devices != 3 ||
		publish.BundleVersion != record.Version {
		t.Errorf("publish move = %+v", publish)
	}

	// A device that changes version gets a since time.
	devs, err := h.db.RolloutDevices(ctx, h.tenant.ID, rl)
	if err != nil {
		t.Fatal(err)
	}
	onSince := 0
	for _, d := range devs {
		if d.OnVersion && d.Since != nil && d.PoliciesLoaded {
			onSince++
		}
	}
	if onSince != 3 {
		t.Errorf("devices on the bundle with a since time and loaded = %d, want 3 (%+v)", onSince, devs)
	}
}
