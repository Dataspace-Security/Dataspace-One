package rollout

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Per-ring gate settings (0182, gap GA29).
//
// A tenant can say, ring by ring, that the gate after it waits for a person
// and how long the ring soaks. The setting only ever adds care:
//
//   - "manual" turns automatic promotion off for that ring, so the ring
//     waits for a person (AwaitingApproval) exactly as a Cautious rollout
//     does; "auto" never turns it on for a Cautious rollout;
//   - a gate soak only lengthens the rollout's own soak, and the store
//     refuses one shorter than Soak, so it can never make a ring move sooner;
//   - the reporting floor, the health gate, the impact gate and the
//     promotion window are untouched -- they run on the result exactly as
//     before;
//   - an Emergency rollout is exempt: it was approved by a second person to
//     reach the fleet now, and it is the one case where waiting is the harm.
//
// The setting is applied to a copy of the rollout before assessment, so every
// existing check reads the effective values and none of them had to change.

// WithRingGate returns r with the gate after its current ring applied.
// Idempotent: applying it to its own result changes nothing.
func (s *Service) WithRingGate(ctx context.Context, r store.Rollout) (store.Rollout, error) {
	if r.Speed == SpeedEmergency || r.Ring >= store.MaxRing {
		return r, nil
	}
	g, err := s.db.RingGateFor(ctx, r.TenantID, r.Ring)
	if err != nil {
		return r, fmt.Errorf("rollout: read ring gate: %w", err)
	}
	return ApplyRingGate(r, g), nil
}

// ApplyRingGate is WithRingGate's rule on its own, without the store.
func ApplyRingGate(r store.Rollout, g store.RingGate) store.Rollout {
	if r.Speed == SpeedEmergency || !g.Set {
		return r
	}
	if g.Mode == store.GateManual {
		r.AutoPromote = false
	}
	if g.SoakSeconds != nil {
		current := int(SoakFor(r).Seconds())
		if *g.SoakSeconds > current {
			secs := *g.SoakSeconds
			r.SoakSeconds = &secs
		}
	}
	return r
}
