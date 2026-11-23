// Package rollout stages policy delivery across the fleet and decides, from
// the fleet's own health, whether a bundle is safe to widen.
//
// The requirement is ADR-0004 §3: no update reaches a full fleet directly. The
// failure this exists to prevent is a policy or detector change that breaks
// endpoints, distributed to every endpoint at once, with the thing that would
// have told us — the agents' own telemetry — arriving after the damage.
package rollout

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// Soak is how long a bundle must hold in a ring before it may widen.
//
// Thirty minutes is enough for a fleet to pick the bundle up, apply it, and
// report a heartbeat or two — the signal cannot exist before that. It is
// deliberately not shorter: the point of a ring is elapsed time under real use,
// not a formality on the way to a full rollout.
const Soak = 30 * time.Minute

// PromoteInterval is how often the promoter looks for work.
const PromoteInterval = time.Minute

// Health thresholds. Crossing any of them halts promotion.
//
// These are intentionally blunt. A subtle model that occasionally lets a bad
// bundle through is worse than a crude one that occasionally stops a good one:
// a halted rollout costs an operator a click, and a bad rollout costs a fleet.
const (
	// MinReportingDevices is how many devices must have taken the bundle before
	// their silence counts as evidence of anything. Below this, a ring cannot
	// pass — but it cannot fail either, so a tenant with three laptops still
	// gets through on the soak timer.
	MinReportingDevices = 3

	// MaxCrashRate is the share of devices on the new bundle that may have
	// recorded a crash. One agent crashing is a bug report; five percent of a
	// ring crashing is a bad release.
	MaxCrashRate = 0.05

	// MinEnforcingRate is the share of a ring's enforce-mode devices that must
	// report an attached kernel shim before the ring counts as having tested
	// enforcement.
	//
	// Not 1.0. A laptop that is off, or one whose driver is mid-install after a
	// reboot, is ordinary and would otherwise stall every rollout on one machine
	// in a drawer. Four in five is enough of a ring to say the bundle was
	// actually applied somewhere.
	MinEnforcingRate = 0.80

	// MaxVerdictTimeoutRate is timeouts per device. A shim that stops getting
	// answers is failing open, which means protection is off even though
	// everything looks healthy from outside.
	MaxVerdictTimeoutRate = 2.0

	// MaxRSSBytes is the agent's memory ceiling from ARCHITECTURE.md §7. A
	// bundle that pushes an agent past it gets the release ripped out by the
	// customer, whether or not it is otherwise correct.
	MaxRSSBytes = 250 << 20

	// MaxCPUPercent is the sustained-average ceiling, with headroom over the 2%
	// target so ordinary bursts do not halt a good rollout.
	MaxCPUPercent = 5.0
)

// There is deliberately no ErrNotReady here. A ring that has not soaked is not
// a failed call: Assess answers with Soaked false and a Reason, so the console
// can say "waiting" rather than "failing" and show how much longer. An error
// would collapse those two into one and lose the distinction the caller needs.

type Clock func() time.Time

type Service struct {
	// notifier announces an automatic halt; nil-safe, see WithNotifier.
	notifier *notify.Service
	db       *store.DB
	now      Clock

	// webhooks announces a halt the health check decided on; nil means no
	// subscribers. See SetWebhooks.
	webhooks *webhooks.Service

	// onAdvance runs after a promotion; see SetOnAdvance.
	onAdvance func(tenantID uuid.UUID, version int64)
}

// SetOnAdvance registers a callback run after a rollout widens to another ring,
// so agents waiting on a long poll can be told the bundle they may now receive
// has changed. Set once at startup; nil-safe at the call site.
func (s *Service) SetOnAdvance(f func(tenantID uuid.UUID, version int64)) { s.onAdvance = f }

// SetWebhooks wires outbound notices for halts the promoter decides on. Set
// once at startup; nil-safe at every call site.
func (s *Service) SetWebhooks(w *webhooks.Service) { s.webhooks = w }

func New(db *store.DB, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, now: now}
}

// Assessment is a promotion decision and the reasoning behind it.
type Assessment struct {
	Ring    int16            `json:"ring"`
	Health  store.RingHealth `json:"health"`
	Promote bool             `json:"promote"`
	// Reason is written for an operator reading a halted rollout, not for a log
	// parser.
	Reason string `json:"reason"`
	// Soaked reports whether enough time has passed, separately from health, so
	// the console can say "waiting" rather than "failing".
	Soaked bool `json:"soaked"`
}

// Assess judges whether a rollout may widen.
func (s *Service) Assess(ctx context.Context, r store.Rollout) (Assessment, error) {
	now := s.now()
	a := Assessment{
		Ring:   r.Ring,
		Soaked: now.Sub(r.RingEnteredAt) >= Soak,
	}

	health, err := s.db.HealthForRing(ctx, r.TenantID, r.DeviceGroupID, r.Ring, r.BundleVersion,
		now.Add(-2*time.Hour))
	if err != nil {
		return Assessment{}, fmt.Errorf("rollout: read ring health: %w", err)
	}
	a.Health = health

	// A ring with nobody in it has nothing to soak: no device can take the bundle
	// there, so waiting says nothing about whether it is safe. A tenant whose few
	// laptops all hash into one ring used to wait thirty minutes in each of the
	// rings before it, hours in all, for a bundle that could not reach anyone
	// in them. Moving on loses nothing: a device that later lands in a ring the
	// rollout has already passed simply receives the bundle, as it always did.
	if health.Devices == 0 {
		a.Soaked = true
		a.Promote = true
		a.Reason = "no devices in this ring, so there is nothing to soak"
		return a, nil
	}

	if !a.Soaked {
		remaining := Soak - now.Sub(r.RingEnteredAt)
		a.Reason = fmt.Sprintf("soaking for another %s", remaining.Round(time.Minute))
		return a, nil
	}

	// A ring nobody is in cannot tell us anything, and waiting forever for a
	// signal that will never come would stall every small tenant's rollout.
	// Time served is the only evidence available, so take it.
	if health.OnVersion < MinReportingDevices {
		a.Promote = true
		a.Reason = fmt.Sprintf("only %d device(s) on this version — too few to judge, promoting on soak time alone",
			health.OnVersion)
		return a, nil
	}

	if rate := float64(health.CrashedDevices) / float64(health.OnVersion); rate > MaxCrashRate {
		a.Reason = fmt.Sprintf("%.0f%% of devices on this bundle have crashed (limit %.0f%%)",
			rate*100, MaxCrashRate*100)
		return a, nil
	}
	if rate := float64(health.VerdictTimeouts) / float64(health.OnVersion); rate > MaxVerdictTimeoutRate {
		a.Reason = fmt.Sprintf("%.1f verdict timeouts per device (limit %.1f) — the shim is failing open",
			rate, MaxVerdictTimeoutRate)
		return a, nil
	}

	// A ring set to enforce whose shims are not attached has soaked without
	// testing enforcement at all: no verdict was applied, so no verdict could
	// have gone wrong, and the clean crash and timeout rates above mean nothing.
	// Promoting on that evidence takes an untested bundle to a wider ring and
	// calls it proven.
	//
	// This is the gate verdict.Server.ShimAttached was written for. Its comment
	// has said "it is a promotion gate" since it was written; the value was
	// dropped by the heartbeat handler, so until now it was not one.
	//
	// Only applies to rings that are meant to enforce. A monitor-mode fleet
	// correctly reports no shim, and gating on it there would stall every M1
	// rollout for ever.
	if health.Enforcing > 0 {
		if rate := float64(health.Blocking) / float64(health.Enforcing); rate < MinEnforcingRate {
			a.Reason = fmt.Sprintf(
				"only %d of %d devices set to enforce have an attached shim (%.0f%%, floor %.0f%%) "+
					"— this ring has not tested enforcement",
				health.Blocking, health.Enforcing, rate*100, MinEnforcingRate*100)
			return a, nil
		}
	}
	if health.MaxRSSBytes > MaxRSSBytes {
		a.Reason = fmt.Sprintf("an agent reached %d MB of memory (limit %d MB)",
			health.MaxRSSBytes>>20, MaxRSSBytes>>20)
		return a, nil
	}
	if health.AvgCPUPercent > MaxCPUPercent {
		a.Reason = fmt.Sprintf("average CPU is %.1f%% (limit %.1f%%)",
			health.AvgCPUPercent, MaxCPUPercent)
		return a, nil
	}

	a.Promote = true
	a.Reason = fmt.Sprintf("%d device(s) healthy on this bundle", health.OnVersion)
	return a, nil
}

// Promote advances a rollout if its current ring passes.
func (s *Service) Promote(ctx context.Context, r store.Rollout) (Assessment, error) {
	a, err := s.Assess(ctx, r)
	if err != nil {
		return Assessment{}, err
	}
	if !a.Promote {
		if a.Soaked {
			// Health said no. Halting is the whole purpose of the check, and it
			// is recorded with the reason so an operator is not left guessing.
			if err := s.db.HaltRollout(ctx, r.TenantID, r.ID, a.Reason); err != nil {
				return a, fmt.Errorf("rollout: halt: %w", err)
			}
			s.webhooks.Emit(ctx, r.TenantID, webhooks.EventRolloutHalted, map[string]any{
				"rollout_id": r.ID.String(), "reason": a.Reason, "halted_by": "health check",
				"link": s.webhooks.Link("/rollout"),
			})
		}
		return a, nil
	}

	if _, err := s.db.AdvanceRollout(ctx, r.TenantID, r.ID, s.now()); err != nil {
		return a, fmt.Errorf("rollout: advance: %w", err)
	}
	if s.onAdvance != nil {
		s.onAdvance(r.TenantID, r.BundleVersion)
	}
	return a, nil
}

// Run promotes eligible rollouts until ctx ends.
//
// Safe on every replica: AdvanceRollout takes a row lock, so two promoters
// cannot skip a ring between them.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(PromoteInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// Every rolling rollout, not only those whose soak has elapsed: Assess
		// is what decides, and it has to see a ring that has nobody in it (which
		// does not soak) as well as one that has served its time. Filtering on
		// the soak here meant a fresh rollout was never looked at for thirty
		// minutes, whatever Assess would have said.
		ready, err := s.db.RolloutsReadyToPromote(ctx, s.now().Add(time.Minute))
		if err != nil {
			log.Warn("could not read rollouts", "err", err)
			continue
		}

		for _, r := range ready {
			assessment, err := s.Promote(ctx, r)
			if err != nil {
				log.Warn("promotion failed", "rollout", r.ID, "err", err)
				continue
			}
			if assessment.Promote {
				log.Info("rollout promoted",
					"tenant", r.TenantID, "bundle_version", r.BundleVersion,
					"from_ring", r.Ring, "reason", assessment.Reason)
			} else {
				log.Warn("rollout halted",
					"tenant", r.TenantID, "bundle_version", r.BundleVersion,
					"ring", r.Ring, "reason", assessment.Reason)
				s.notifier.Emit(ctx, r.TenantID, notify.RolloutHalted, notify.Payload{
					Title: "Rollout halted",
					Body: fmt.Sprintf("Bundle v%d failed its gate at the %s ring: %s",
						r.BundleVersion, RingName(r.Ring), assessment.Reason),
					Link: "/rollout",
				})
			}
		}
	}
}

// RingName is the operator-facing label for a ring.
func RingName(ring int16) string {
	switch ring {
	case store.RingInternal:
		return "internal"
	case store.RingCanary:
		return "canary (1%)"
	case store.RingEarly:
		return "early (10%)"
	case store.RingBroad:
		return "broad (50%)"
	case store.RingGeneral:
		return "general (100%)"
	default:
		return fmt.Sprintf("ring %d", ring)
	}
}

// AssignRings gives every unpinned device its derived ring.
//
// Run at enrollment and as a backfill. Pinned devices are left alone, because
// the pilot group is chosen by a human who knows which machines can absorb a
// bad day.
func (s *Service) AssignRings(ctx context.Context, tenantID uuid.UUID) (int, error) {
	devices, err := s.db.ListDevices(ctx, tenantID)
	if err != nil {
		return 0, err
	}

	assigned := 0
	for _, d := range devices {
		if err := s.db.SetDerivedRing(ctx, tenantID, d.ID, store.RingFor(d.ID)); err != nil {
			continue
		}
		assigned++
	}
	return assigned, nil
}

// WithNotifier makes an automatic halt announce itself through the
// notification fan-out, the same event the console's own halt button
// emits. Returns the service for chaining at construction.
func (s *Service) WithNotifier(n *notify.Service) *Service {
	s.notifier = n
	return s
}
