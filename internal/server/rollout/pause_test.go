package rollout_test

// Round 6 (fleet finding 25): a paused policy rollout does not widen, its
// soak does not count the paused time, the promoter leaves it alone, and an
// override refresh carries the pause forward (migration 0279).

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// near reports whether got is within a minute of want: the rollout's ring
// clock starts at the database's now(), the harness clock a moment before.
func near(got, want time.Duration) bool {
	d := got - want
	return d > -time.Minute && d < time.Minute
}

func TestAPausedRingsSoakDoesNotCountThePausedTime(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	var pilots []store.Device
	for i := 0; i < 5; i++ {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		pilots = append(pilots, d)
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	rl, err := h.db.ActiveRollout(ctx, h.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}

	// Ten minutes into a thirty-minute soak, pause it.
	h.now = h.now.Add(10 * time.Minute)
	paused, err := h.db.PauseRollout(ctx, h.tenant.ID, rl.ID, "checking the finance laptops", h.now)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if paused.Status != store.RolloutStatusPaused || paused.PausedAt == nil || paused.Ring != store.RingInternal {
		t.Fatalf("paused rollout = %+v", paused)
	}
	if _, err := h.db.PauseRollout(ctx, h.tenant.ID, rl.ID, "again", h.now); !errors.Is(err, store.ErrRolloutPaused) {
		t.Errorf("second pause err = %v, want ErrRolloutPaused", err)
	}

	// Two hours later, long past the soak by the wall clock: still not
	// soaked, about twenty minutes left, and nothing widens it.
	h.now = h.now.Add(2 * time.Hour)
	for _, d := range pilots {
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	a := h.assess(t)
	if !a.Paused || a.Promote || a.Soaked {
		t.Fatalf("paused assessment = %+v, want paused, not soaked, not promoting", a)
	}
	if got := time.Duration(a.SoakRemaining) * time.Second; !near(got, 20*time.Minute) {
		t.Errorf("soak left while paused = %v, want about 20 min", got)
	}

	// The promoter does not read it, Promote leaves it where it is, and an
	// advance is refused.
	ready, err := h.db.RolloutsReadyToPromote(ctx, h.now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ready to promote: %v", err)
	}
	for _, r := range ready {
		if r.ID == rl.ID {
			t.Fatal("the promoter reads a paused rollout")
		}
	}
	current, _ := h.db.ActiveRollout(ctx, h.tenant.ID)
	if _, err := h.svc.Promote(ctx, current); err != nil {
		t.Fatalf("promote paused: %v", err)
	}
	if _, err := h.db.AdvanceRollout(ctx, h.tenant.ID, rl.ID, store.RingInternal, h.now); !errors.Is(err, store.ErrRolloutPaused) {
		t.Errorf("advance while paused err = %v, want ErrRolloutPaused", err)
	}
	if _, _, err := h.svc.PromoteThroughRings(ctx, h.tenant.ID, rl.ID); !errors.Is(err, store.ErrRolloutPaused) {
		t.Errorf("promote through rings while paused err = %v, want ErrRolloutPaused", err)
	}
	if after, _ := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID); after.Status != store.RolloutStatusPaused || after.Ring != store.RingInternal {
		t.Fatalf("after promote attempts = %s at ring %d, want paused at the pilot ring", after.Status, after.Ring)
	}
	// Its bundle is still what the pilot ring is served.
	if b, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, store.RingInternal); err != nil || b.Version != record.Version {
		t.Errorf("pilot ring while paused is served v%d (%v), want v%d", b.Version, err, record.Version)
	}

	// Resume: the same ring, and the soak carries on with about twenty
	// minutes left.
	resumed, err := h.db.ResumeRollout(ctx, h.tenant.ID, rl.ID, h.now)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.Status != "rolling" || resumed.Ring != store.RingInternal || resumed.PausedAt != nil {
		t.Fatalf("resumed rollout = %+v", resumed)
	}
	if got := time.Duration(resumed.PausedSeconds) * time.Second; !near(got, 2*time.Hour) {
		t.Errorf("paused seconds = %v, want about 2 h", got)
	}
	if _, err := h.db.ResumeRollout(ctx, h.tenant.ID, rl.ID, h.now); !errors.Is(err, store.ErrRolloutNotPaused) {
		t.Errorf("second resume err = %v, want ErrRolloutNotPaused", err)
	}
	a = h.assess(t)
	if a.Paused || a.Soaked || a.Promote {
		t.Fatalf("just-resumed assessment = %+v, want soaking", a)
	}
	if got := time.Duration(a.SoakRemaining) * time.Second; !near(got, 20*time.Minute) {
		t.Errorf("soak left after resume = %v, want about 20 min", got)
	}

	// Twenty-one minutes later it has soaked, and the promoter widens it.
	h.now = h.now.Add(21 * time.Minute)
	for _, d := range pilots {
		h.heartbeat(t, d, record.Version, store.DeviceHealth{})
	}
	current, _ = h.db.ActiveRollout(ctx, h.tenant.ID)
	if a, err := h.svc.Promote(ctx, current); err != nil || !a.Promote {
		t.Fatalf("promote after the soak = %+v (%v), want it widened", a, err)
	}
	widened, _ := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	if widened.Ring != store.RingCanary || widened.PausedSeconds != 0 {
		t.Errorf("after widening ring=%d paused_seconds=%d, want canary and a fresh clock", widened.Ring, widened.PausedSeconds)
	}
}

// A ring that had already soaked when it was paused is not halted or
// widened while paused, whatever its health says.
func TestThePromoterLeavesAPausedRolloutAlone(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	record := h.publish(t)
	for i := 0; i < 10; i++ {
		d := h.device(t, fmt.Sprintf("pilot-%d", i), store.RingInternal)
		health := store.DeviceHealth{}
		if i < 3 {
			health.Crashes = 4 // 30% crashing: a rolling ring would halt
		}
		h.heartbeat(t, d, record.Version, health)
	}
	rl, _ := h.db.ActiveRollout(ctx, h.tenant.ID)
	h.now = h.now.Add(rollout.Soak + time.Minute)
	if _, err := h.db.PauseRollout(ctx, h.tenant.ID, rl.ID, "looking at the crashes", h.now); err != nil {
		t.Fatalf("pause: %v", err)
	}
	current, _ := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID)
	a, err := h.svc.Promote(ctx, current)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if !a.Paused || a.Promote {
		t.Errorf("assessment = %+v, want paused", a)
	}
	if after, _ := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID); after.Status != store.RolloutStatusPaused {
		t.Errorf("status = %s, want still paused (not halted, not widened)", after.Status)
	}
	// A person may still halt it, for good.
	if err := h.db.HaltRollout(ctx, h.tenant.ID, rl.ID, "crashing"); err != nil {
		t.Fatalf("halt from paused: %v", err)
	}
	if after, _ := h.db.RolloutByID(ctx, h.tenant.ID, rl.ID); after.Status != "halted" || after.PausedAt != nil {
		t.Errorf("after halt = %+v, want halted with no pause left on it", after)
	}
	if _, err := h.db.ResumeRollout(ctx, h.tenant.ID, rl.ID, h.now); !errors.Is(err, store.ErrNoRollout) {
		t.Errorf("resume a halted rollout err = %v, want ErrNoRollout", err)
	}
}

// An override refresh re-signs a paused rollout's bundle and carries the
// pause forward -- still paused, the same stopped clock -- rather than
// quietly resuming it.
func TestOverrideRefreshKeepsARolloutPaused(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.publish(t)
	rl, _ := h.db.ActiveRollout(ctx, h.tenant.ID)
	h.now = h.now.Add(5 * time.Minute)
	if _, err := h.db.PauseRollout(ctx, h.tenant.ID, rl.ID, "hold on", h.now); err != nil {
		t.Fatalf("pause: %v", err)
	}
	rl, _ = h.db.ActiveRollout(ctx, h.tenant.ID)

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
		t.Fatalf("refreshed = %+v (%v)", refreshed, err)
	}
	if refreshed.Status != store.RolloutStatusPaused || refreshed.PausedAt == nil ||
		!refreshed.PausedAt.Equal(*rl.PausedAt) || refreshed.PauseReason == nil || *refreshed.PauseReason != "hold on" {
		t.Errorf("refreshed rollout = %+v, want the pause carried forward", refreshed)
	}
	if b, err := h.db.LatestBundleForRing(ctx, h.tenant.ID, nil, store.RingInternal); err != nil || b.Version != reSigned.Version {
		t.Errorf("pilot ring served v%d (%v), want the re-signed v%d", b.Version, err, reSigned.Version)
	}
}
