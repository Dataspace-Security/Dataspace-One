package rollout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// What the three ring rollouts (policy bundles here, agent updates in
// internal/server/agentupdate, fleet-ring patch deployments in
// internal/server/patch) share about a ring after the pilot: an empty one is
// skipped, a small one needs only as many reports as it has devices, and once
// the pilot has passed a person may promote through the rest in one action.

// SkippedNoDevices is the audit text of a ring after the pilot that the
// promoter passed because no device is in it.
const SkippedNoDevices = "skipped: no devices in ring"

// SkippedBy is the audit actor of a ring the promoter skipped on its own.
const SkippedBy = "system:promoter"

// ReportingFloor is how many of a ring's devices must have reported within
// its soak before the ring widens on its own, and whether the ring is
// skipped instead. enrolled is the devices in the ring.
//
//   - The pilot ring always needs MinReportingForAutoPromote: it is the ring a
//     person chose, and the first evidence that anything is safe. An empty or
//     one-device pilot waits for a manual promote.
//   - A later ring with no devices has nothing to soak and nobody to report,
//     so it is skipped (skip true).
//   - A later ring with devices needs MinReportingForAutoPromote of them, or
//     all of them when it has fewer: a one-device ring widens once its one
//     device has reported.
func ReportingFloor(pilot bool, enrolled int) (floor int, skip bool) {
	if pilot {
		return MinReportingForAutoPromote, false
	}
	if enrolled <= 0 {
		return 0, true
	}
	return min(MinReportingForAutoPromote, enrolled), false
}

// AwaitingDevicesReason is the operator's sentence for a ring below its
// reporting floor. noun is "device" or "machine", what is what they reported
// on ("on this bundle"), and manual the way on ("manual promote").
func AwaitingDevicesReason(ringName string, enrolled, reporting, floor int, noun, what, manual string) string {
	if enrolled == 0 {
		return fmt.Sprintf("no %ss in the %s ring, so it will not advance on its own; "+
			"it needs %d or more reporting %ss, or a %s", noun, ringName, floor, noun, manual)
	}
	need := fmt.Sprintf("%d or more", floor)
	if floor == 1 {
		need = "its 1"
	}
	return fmt.Sprintf("%d %s(s) in the %s ring have reported %s; "+
		"it needs %s to advance on its own, or a %s", reporting, noun, ringName, what, need, manual)
}

var (
	// ErrPilotNotPassed is a promote through every ring asked for while the
	// rollout is still at its first ring: the pilot is promoted on its own.
	ErrPilotNotPassed = errors.New("the pilot ring has not passed yet; promote it on its own first")
	// ErrAtLastRing is a promote through every ring with none left to enter.
	ErrAtLastRing = errors.New("the rollout is already at its last ring")
	// ErrWalkBlocked is a promote through every ring that could not widen
	// even the first: Walk.StopReason says why.
	ErrWalkBlocked = errors.New("could not promote")
)

// WalkStep is one ring a promote through every ring widened past.
type WalkStep struct {
	From     int    `json:"from_ring"`
	To       int    `json:"to_ring"`
	FromName string `json:"from_ring_name"`
	ToName   string `json:"to_ring_name"`
}

// Walk is what a promote through every remaining ring did.
type Walk struct {
	FromRing int        `json:"from_ring"`
	Ring     int        `json:"ring"`
	RingName string     `json:"ring_name"`
	Steps    []WalkStep `json:"steps"`
	// Stopped: a freeze, a closed promotion window or a failed health (or
	// impact) check held a ring before the last; StopReason names the ring
	// and the reason, and Ring is where the rollout now stands.
	Stopped    bool   `json:"stopped"`
	StopReason string `json:"stop_reason,omitempty"`
	Frozen     bool   `json:"frozen,omitempty"`
}

// Stop records why the walk ended at the named ring.
func (w *Walk) Stop(ringName, why string, frozen bool) {
	w.Stopped = true
	w.Frozen = frozen
	w.StopReason = fmt.Sprintf("stopped at the %s ring: %s", ringName, why)
}

// Step records one ring passed.
func (w *Walk) Step(from, to int, fromName, toName string) {
	w.Steps = append(w.Steps, WalkStep{From: from, To: to, FromName: fromName, ToName: toName})
	w.Ring, w.RingName = to, toName
}

// Err is ErrWalkBlocked, with the reason, when the walk stopped before
// widening any ring; nil otherwise.
func (w Walk) Err() error {
	if len(w.Steps) == 0 && w.Stopped {
		return fmt.Errorf("%w: %s", ErrWalkBlocked, w.StopReason)
	}
	return nil
}

// WindowStop is why the tenant's promotion window holds a person's promote
// through every ring at now, or "" when it does not: a freeze or a closed
// window stops it, whatever the rollout's speed.
func WindowStop(w store.RolloutWindow, now time.Time) (why string, frozen bool) {
	if ok, reason, _ := w.Allows(now); !ok {
		return reason, w.FreezeUntil != nil && now.Before(*w.FreezeUntil)
	}
	return "", false
}

// PromoteThroughRings widens a policy rollout ring by ring through every
// remaining ring, up to and into the last (general) ring, where it soaks and
// completes as usual. It is a person's action, so a ring's unfinished soak,
// too few reporting devices and a cautious speed do not stop it, as they do
// not stop a promote by hand; it stops at the first ring where the promotion
// window is frozen or closed, the ring's health check fails, or the impact
// gate holds it, and says which.
//
// Only after the pilot ring has passed (ErrPilotNotPassed otherwise).
func (s *Service) PromoteThroughRings(ctx context.Context, tenantID, id uuid.UUID) (Walk, store.Rollout, error) {
	r, err := s.db.RolloutByID(ctx, tenantID, id)
	if err == nil && r.Status == store.RolloutStatusPaused {
		return Walk{}, r, store.ErrRolloutPaused
	}
	if err != nil || r.Status != "rolling" {
		return Walk{}, store.Rollout{}, store.ErrNoRollout
	}
	if r.Ring <= store.RingInternal {
		return Walk{}, r, ErrPilotNotPassed
	}
	if r.Ring >= store.MaxRing {
		return Walk{}, r, ErrAtLastRing
	}
	walk := Walk{FromRing: int(r.Ring), Ring: int(r.Ring), RingName: RingName(r.Ring)}
	for r.Ring < store.MaxRing {
		now := s.now()
		win, err := s.db.GetRolloutWindow(ctx, tenantID)
		if err != nil {
			return walk, r, fmt.Errorf("rollout: read promotion window: %w", err)
		}
		if why, frozen := WindowStop(win, now); why != "" {
			walk.Stop(RingName(r.Ring), why, frozen)
			break
		}
		a, err := s.assess(ctx, r)
		if err != nil {
			return walk, r, err
		}
		if a.Hold {
			walk.Stop(RingName(r.Ring), a.Reason, false)
			break
		}
		// The health thresholds, whether or not the ring has soaked: a ring
		// already crashing is evidence now.
		if why := healthFailure(a.Health); why != "" {
			walk.Stop(RingName(r.Ring), why, false)
			break
		}
		ring, err := s.db.AdvanceRollout(ctx, tenantID, id, r.Ring, now)
		if err != nil {
			if len(walk.Steps) > 0 && errors.Is(err, store.ErrStaleRollout) {
				walk.Stop(RingName(r.Ring), "the rollout moved on while this was being done", false)
				break
			}
			if len(walk.Steps) > 0 && errors.Is(err, store.ErrRolloutPaused) {
				walk.Stop(RingName(r.Ring), "someone paused the rollout while this was being done", false)
				break
			}
			return walk, r, err
		}
		walk.Step(int(r.Ring), int(ring), RingName(r.Ring), RingName(ring))
		r.Ring, r.RingEnteredAt, r.HeldAt, r.PausedSeconds = ring, now, nil, 0
	}
	if len(walk.Steps) > 0 && s.onAdvance != nil {
		s.onAdvance(tenantID, r.BundleVersion)
	}
	return walk, r, walk.Err()
}

// auditSkip records a ring the promoter skipped because no device is in it.
func (s *Service) auditSkip(ctx context.Context, r store.Rollout, to int16) error {
	detail, err := json.Marshal(map[string]any{
		"reason":         SkippedNoDevices,
		"ring":           r.Ring,
		"ring_name":      RingName(r.Ring),
		"to_ring":        to,
		"rollout_id":     r.ID.String(),
		"bundle_version": r.BundleVersion,
	})
	if err != nil {
		return err
	}
	_, err = s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: r.TenantID, OccurredAt: s.now(), ActorEmail: SkippedBy,
		Action: "rollout.ring_skipped", TargetType: "rollout", TargetID: r.ID.String(),
		Detail: detail,
	})
	return err
}
