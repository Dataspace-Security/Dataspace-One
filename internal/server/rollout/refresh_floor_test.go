package rollout_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// refreshedRollout publishes, moves the rollout to ring (and holds it when
// held), then re-signs the bundle the way an override refresh does -- new
// version, ring clock and hold carried -- and returns the carried row and the
// new version. The clock is left past the carried ring clock's soak.
func (h *harness) refreshedRollout(t *testing.T, ring int16, held bool) (store.Rollout, int64) {
	t.Helper()
	ctx := context.Background()
	h.publish(t)
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	for rl.Ring < ring {
		if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, rl.Ring, h.now); err != nil {
			t.Fatalf("advance: %v", err)
		}
		if rl, err = h.db.ActiveRollout(ctx, h.tenant.ID); err != nil {
			t.Fatalf("active rollout: %v", err)
		}
	}
	if held {
		if _, err := h.db.HoldRollout(ctx, h.tenant.ID, rl.ID, "held", h.now); err != nil {
			t.Fatalf("hold: %v", err)
		}
		if rl, err = h.db.ActiveRollout(ctx, h.tenant.ID); err != nil {
			t.Fatalf("active rollout: %v", err)
		}
	}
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
	if err != nil || refreshed.BundleVersion != reSigned.Version {
		t.Fatalf("refreshed rollout = %+v (%v)", refreshed, err)
	}
	h.now = h.now.Add(rollout.Soak + time.Minute)
	return refreshed, reSigned.Version
}

func (h *harness) assessRow(t *testing.T, r store.Rollout) rollout.Assessment {
	t.Helper()
	a, err := h.svc.Assess(context.Background(), r)
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	return a
}

// A refreshed, unheld later ring with one device carries the old ring clock,
// so it is soaked, but nothing has reported on the new version: it waits for
// that one device rather than widening on soak time alone.
func TestRefreshedLaterRingOfOneNeedsItsDeviceToReportOnTheNewVersion(t *testing.T) {
	h := newHarness(t)
	dev := h.device(t, "canary-a", store.RingCanary)
	r, v := h.refreshedRollout(t, store.RingCanary, false)

	a := h.assessRow(t, r)
	if a.Promote || !a.AwaitingDevices || a.ReportingNeeded != 1 {
		t.Fatalf("before the device reports: %+v, want awaiting 1 device and no promote", a)
	}
	h.heartbeat(t, dev, v, store.DeviceHealth{})
	if a := h.assessRow(t, r); !a.Promote || a.AwaitingDevices {
		t.Fatalf("after the device reports on the new version: %+v, want promote", a)
	}
}

// A refreshed pilot ring needs two devices on the new version, not one.
func TestRefreshedPilotRingNeedsTwoOnTheNewVersion(t *testing.T) {
	h := newHarness(t)
	a1 := h.device(t, "pilot-a", store.RingInternal)
	a2 := h.device(t, "pilot-b", store.RingInternal)
	r, v := h.refreshedRollout(t, store.RingInternal, false)

	if a := h.assessRow(t, r); a.Promote || !a.AwaitingDevices || a.ReportingNeeded != rollout.MinReportingForAutoPromote {
		t.Fatalf("no reports: %+v", a)
	}
	h.heartbeat(t, a1, v, store.DeviceHealth{})
	if a := h.assessRow(t, r); a.Promote || !a.AwaitingDevices {
		t.Fatalf("one report: %+v, want still waiting", a)
	}
	h.heartbeat(t, a2, v, store.DeviceHealth{})
	if a := h.assessRow(t, r); !a.Promote {
		t.Fatalf("two reports: %+v, want promote", a)
	}
}

// A refreshed later ring with no devices is still skipped.
func TestRefreshedEmptyLaterRingIsStillSkipped(t *testing.T) {
	h := newHarness(t)
	r, _ := h.refreshedRollout(t, store.RingCanary, false)
	if a := h.assessRow(t, r); !a.Promote || !a.Skipped {
		t.Fatalf("empty refreshed ring: %+v, want skipped", a)
	}
}

// A refreshed held ring with one reporting device stays held.
func TestRefreshedHeldRingOfOneStaysHeld(t *testing.T) {
	h := newHarness(t)
	dev := h.device(t, "canary-a", store.RingCanary)
	r, v := h.refreshedRollout(t, store.RingCanary, true)
	h.heartbeat(t, dev, v, store.DeviceHealth{})
	if a := h.assessRow(t, r); a.Promote || !a.Hold {
		t.Fatalf("held ring: %+v, want held", a)
	}
}
