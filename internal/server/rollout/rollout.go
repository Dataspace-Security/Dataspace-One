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
	"errors"
	"fmt"
	"log/slog"
	"strings"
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
	// their silence counts as evidence of anything. It is now only the floor a
	// *refreshed* ring must clear to be re-judged on its own (the HeldAt case
	// below); the ordinary auto-promotion floor is MinReportingForAutoPromote.
	MinReportingDevices = 3

	// MinReportingForAutoPromote is the smallest ring that may widen itself.
	// I7: a ring with fewer devices actually checking in says too little about
	// whether the bundle is safe to trust a timer with, so it waits for a
	// person to promote it by hand instead. An empty ring and a one-device
	// ring both fall under this.
	MinReportingForAutoPromote = 2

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

// Publish speeds (0094). A speed fixes how long each ring soaks, whether the
// promoter widens it on its own, and whether the impact gate applies.
const (
	// SpeedStandard is the default: Soak per ring, automatic promotion while
	// the health and impact gates pass.
	SpeedStandard = "standard"
	// SpeedCautious applies the same gates and soak, but every ring waits for
	// a person to widen it.
	SpeedCautious = "cautious"
	// SpeedEmergency has no soak and no impact gate -- it is for a block that
	// has to reach the fleet now -- but still halts on agent health. It is
	// only ever started by a second person's approval.
	SpeedEmergency = "emergency"
)

// ValidSpeed reports whether s names a speed; empty is standard.
func ValidSpeed(s string) bool {
	switch s {
	case "", SpeedStandard, SpeedCautious, SpeedEmergency:
		return true
	}
	return false
}

// RolloutOptionsFor is how a rollout at a speed is stored.
func RolloutOptionsFor(speed string) store.RolloutOptions {
	switch speed {
	case SpeedCautious:
		return store.RolloutOptions{Speed: SpeedCautious, AutoPromote: false}
	case SpeedEmergency:
		zero := 0
		return store.RolloutOptions{Speed: SpeedEmergency, AutoPromote: true, SoakSeconds: &zero}
	default:
		return store.RolloutOptions{Speed: SpeedStandard, AutoPromote: true}
	}
}

// SoakFor is how long a rollout's rings soak.
func SoakFor(r store.Rollout) time.Duration {
	if r.SoakSeconds != nil {
		return time.Duration(*r.SoakSeconds) * time.Second
	}
	return Soak
}

// Policy-impact thresholds. The impact gate compares what devices on the new
// bundle do with what the same ring's devices did on earlier versions over
// ImpactBaselineWindow before the rollout started, as rates per device-hour.
//
// A metric trips when it is more than MaxImpactRatio times its baseline rate
// AND at least its floor in absolute terms, so a quiet ring going from one
// block to three does not stop a rollout. A tripped metric HOLDS the rollout
// for a person rather than halting it: a jump in blocks is as often a new
// policy doing exactly what it was written to do as one misfiring, and only
// someone who knows which can tell.
const (
	ImpactBaselineWindow = 7 * 24 * time.Hour
	MaxImpactRatio       = 3.0

	MinImpactBlocks    = 10
	MinImpactWarns     = 10
	MinImpactOverrides = 5
	MinImpactIncidents = 3
)

// ImpactMetric is one measure the impact gate compares.
type ImpactMetric struct {
	Name string `json:"name"`
	// Count and BaselineCount are raw numbers in each window.
	Count         int64 `json:"count"`
	BaselineCount int64 `json:"baseline_count"`
	// Rate and BaselineRate are per device-hour.
	Rate         float64 `json:"rate"`
	BaselineRate float64 `json:"baseline_rate"`
	Floor        int64   `json:"floor"`
	Tripped      bool    `json:"tripped"`
}

// Impact is the impact gate's reading of one ring.
type Impact struct {
	// Checked is false when the gate did not apply, with Skipped saying why.
	Checked bool   `json:"checked"`
	Skipped string `json:"skipped,omitempty"`
	// Hours and BaselineHours are the two windows' lengths.
	Hours         float64        `json:"hours"`
	BaselineHours float64        `json:"baseline_hours"`
	Metrics       []ImpactMetric `json:"metrics,omitempty"`
}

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
	// Hold is set when health passed but the impact gate did not: the
	// rollout waits for a person instead of halting.
	Hold bool `json:"hold"`
	// AwaitingApproval is a cautious rollout whose ring passed every gate
	// and is waiting for someone to widen it.
	AwaitingApproval bool `json:"awaiting_approval"`
	// AwaitingDevices is I7: the ring holds fewer than MinReportingForAutoPromote
	// devices that have actually reported (or none in it at all), so it will
	// not advance on its own. It is not a failure: a person widens it by hand,
	// or pins more devices into the ring, and it moves.
	AwaitingDevices bool `json:"awaiting_devices"`
	// SoakEndsAt is when the current ring's soak ends.
	SoakEndsAt time.Time `json:"soak_ends_at"`
	// OutsideWindow is a ring that would widen but the tenant's promotion
	// window is closed (or a freeze is on, which also sets Frozen);
	// WindowOpensAt is when it next may. Neither is a failure.
	OutsideWindow bool       `json:"outside_window,omitempty"`
	Frozen        bool       `json:"frozen,omitempty"`
	WindowOpensAt *time.Time `json:"window_opens_at,omitempty"`
	Impact        *Impact    `json:"impact,omitempty"`
}

// Assess judges whether a rollout may widen: the soak, agent health, policy
// impact, and then whether the tenant's promotion window is open.
func (s *Service) Assess(ctx context.Context, r store.Rollout) (Assessment, error) {
	a, err := s.assess(ctx, r)
	if err != nil || !a.Promote || r.Speed == SpeedEmergency {
		return a, err
	}
	w, err := s.db.GetRolloutWindow(ctx, r.TenantID)
	if err != nil {
		return Assessment{}, fmt.Errorf("rollout: read promotion window: %w", err)
	}
	ok, why, next := w.Allows(s.now())
	if ok {
		return a, nil
	}
	a.Promote = false
	a.OutsideWindow = true
	a.Frozen = w.FreezeUntil != nil && s.now().Before(*w.FreezeUntil)
	if !next.IsZero() {
		a.WindowOpensAt = &next
	}
	a.Reason = fmt.Sprintf("ready to widen (%s), but %s", a.Reason, why)
	return a, nil
}

func (s *Service) assess(ctx context.Context, r store.Rollout) (Assessment, error) {
	now := s.now()
	soak := SoakFor(r)
	a := Assessment{
		Ring:       r.Ring,
		Soaked:     now.Sub(r.RingEnteredAt) >= soak,
		SoakEndsAt: r.RingEnteredAt.Add(soak),
	}

	health, err := s.db.HealthForRing(ctx, r.TenantID, r.DeviceGroupID, r.Ring, r.BundleVersion,
		now.Add(-2*time.Hour))
	if err != nil {
		return Assessment{}, fmt.Errorf("rollout: read ring health: %w", err)
	}
	a.Health = health

	// A ring advances on its own only when enough of it has actually checked in
	// ON THIS BUNDLE. A device that never reported back has told us nothing
	// about the bundle it was offered, so a ring with nobody reporting (an empty
	// ring, or one whose devices are all off) is not promoted on soak time
	// alone: it waits for a person to promote it by hand, or for more devices
	// to be pinned into the ring. That is the I7 rule -- refuse auto-promotion
	// out of an empty ring, require at least two reporting devices, otherwise
	// a manual promote. Devices that later land in a ring the rollout has
	// already passed still receive the bundle, as always; a passed ring is a
	// superset, so nothing is lost by waiting.
	//
	// Emergency rollouts keep the old behavior: they exist to reach a fleet
	// that has to be blocked NOW, and halting one for want of a reporting
	// device would defeat the point. The health gate still applies to them.
	if r.Speed != SpeedEmergency && health.ReportingOnVersion < MinReportingForAutoPromote {
		a.AwaitingDevices = true
		a.Soaked = true // the clock is not the issue; the evidence is
		if health.Devices == 0 {
			a.Reason = "no devices in this ring, so it will not advance on its own; pin 2 or more devices into it, or promote by hand"
		} else {
			a.Reason = fmt.Sprintf(
				"only %d device(s) in this ring have checked in on this bundle (%d need to report for it to advance on its own); promote by hand, or pin more devices into the ring",
				health.ReportingOnVersion, MinReportingForAutoPromote)
		}
		return a, nil
	}

	if !a.Soaked {
		remaining := soak - now.Sub(r.RingEnteredAt)
		a.Reason = fmt.Sprintf("soaking for another %s", remaining.Round(time.Minute))
		return a, nil
	}

	// A ring with too few devices on it cannot tell us much, and waiting forever
	// for a signal that will never come would stall every small tenant's
	// rollout. Time served is the only evidence available, so take it.
	//
	// Except where a person already put this ring on hold: an override
	// refresh (internal/server/bundle's RefreshOverrides) re-signs the bundle
	// under a new version but keeps the ring clock, and health and impact are
	// read per version -- so the refreshed row starts with OnVersion zero and
	// this "too few to judge" branch would otherwise promote it on soak time
	// alone, silently wiping out the hold. A held ring stays held: the only
	// thing that widens it again is a person (AdvanceRollout), which is what
	// "re-soak the affected scope" means here.
	if health.OnVersion < MinReportingDevices {
		if r.HeldAt != nil {
			a.Hold = true
			a.Reason = fmt.Sprintf("still held for a person: the refreshed bundle has %d device(s) on it, "+
				"too few to re-judge, and a held ring is not widened on soak time alone", health.OnVersion)
			return a, nil
		}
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
	return s.withImpact(ctx, r, a, now)
}

// withImpact applies the policy-impact gate to an assessment that health has
// already passed, and marks a cautious rollout as waiting for a person.
func (s *Service) withImpact(ctx context.Context, r store.Rollout, a Assessment, now time.Time) (Assessment, error) {
	impact, err := s.impact(ctx, r, a.Health, now)
	if err != nil {
		return Assessment{}, err
	}
	a.Impact = &impact
	var tripped []string
	for _, m := range impact.Metrics {
		if m.Tripped {
			tripped = append(tripped, describeMetric(m))
		}
	}
	if len(tripped) > 0 {
		a.Promote = false
		a.Hold = true
		a.Reason = "held for review: " + strings.Join(tripped, "; ")
		return a, nil
	}
	if !r.AutoPromote {
		a.AwaitingApproval = true
		a.Reason += " — waiting for someone to widen it"
	}
	return a, nil
}

func describeMetric(m ImpactMetric) string {
	if m.BaselineRate == 0 {
		return fmt.Sprintf("%d %s on this version, none before it", m.Count, m.Name)
	}
	ratio := m.Rate / m.BaselineRate
	if ratio >= 100 {
		// Past this the exact multiple is noise from a tiny baseline.
		return fmt.Sprintf("%s at over 100× the rate on earlier versions (%d in this ring)", m.Name, m.Count)
	}
	return fmt.Sprintf("%s at %.1f× the rate on earlier versions (%d in this ring)", m.Name, ratio, m.Count)
}

// impact measures the current ring on this bundle against the same ring on
// earlier versions.
func (s *Service) impact(ctx context.Context, r store.Rollout, health store.RingHealth, now time.Time) (Impact, error) {
	if r.Speed == SpeedEmergency {
		return Impact{Skipped: "an emergency publish skips the impact gate"}, nil
	}
	if health.OnVersion == 0 {
		return Impact{Skipped: "no device in this ring is on this version yet"}, nil
	}
	earlier, err := s.db.HasEarlierBundle(ctx, r.TenantID, r.DeviceGroupID, r.BundleVersion)
	if err != nil {
		return Impact{}, fmt.Errorf("rollout: earlier bundle: %w", err)
	}
	if !earlier {
		return Impact{Skipped: "the first bundle in this scope has nothing to compare with"}, nil
	}

	cur, err := s.db.RingImpact(ctx, r.TenantID, r.DeviceGroupID, r.Ring,
		r.BundleVersion, r.BundleVersion, r.RingEnteredAt, now)
	if err != nil {
		return Impact{}, err
	}
	base, err := s.db.RingImpact(ctx, r.TenantID, r.DeviceGroupID, r.Ring,
		1, r.BundleVersion-1, r.StartedAt.Add(-ImpactBaselineWindow), r.StartedAt)
	if err != nil {
		return Impact{}, err
	}

	// Rates per device-hour, so a seven-day baseline and a thirty-minute ring
	// are comparable. A quarter of an hour is the least either window counts
	// as, so a promote seconds after a ring was entered cannot divide by
	// almost nothing.
	hours := max(now.Sub(r.RingEnteredAt).Hours(), 0.25)
	baseHours := ImpactBaselineWindow.Hours()
	curDH := float64(health.OnVersion) * hours
	baseDH := float64(max(health.Devices, 1)) * baseHours

	metric := func(name string, n, b, floor int64) ImpactMetric {
		m := ImpactMetric{Name: name, Count: n, BaselineCount: b, Floor: floor,
			Rate: float64(n) / curDH, BaselineRate: float64(b) / baseDH}
		m.Tripped = n >= floor && m.Rate > MaxImpactRatio*m.BaselineRate
		return m
	}
	return Impact{
		Checked: true, Hours: hours, BaselineHours: baseHours,
		Metrics: []ImpactMetric{
			metric("blocks", cur.Blocks, base.Blocks, MinImpactBlocks),
			metric("warnings", cur.Warns, base.Warns, MinImpactWarns),
			metric("user overrides", cur.Overrides, base.Overrides, MinImpactOverrides),
			metric("new incidents", cur.Incidents, base.Incidents, MinImpactIncidents),
		},
	}, nil
}

// Promote advances a rollout if its current ring passes.
func (s *Service) Promote(ctx context.Context, r store.Rollout) (Assessment, error) {
	a, err := s.Assess(ctx, r)
	if err != nil {
		return Assessment{}, err
	}
	if a.OutsideWindow {
		// Waiting for the window or the end of a freeze: not a failure.
		return a, nil
	}
	if a.AwaitingDevices {
		// I7: a ring with fewer than the floor of reporting devices is not a
		// failure and not a hold -- it simply cannot advance on its own. It
		// waits for a person to promote it (the console's promote button) or
		// for more devices to be pinned into the ring.
		return a, nil
	}
	if a.Hold {
		// The impact gate asks a person; the rollout stays where it is.
		newly, err := s.db.HoldRollout(ctx, r.TenantID, r.ID, a.Reason, s.now())
		if err != nil {
			return a, fmt.Errorf("rollout: hold: %w", err)
		}
		if newly {
			s.notifier.Emit(ctx, r.TenantID, notify.RolloutHalted, notify.Payload{
				Title: "Rollout held for review",
				Body: fmt.Sprintf("Bundle v%d is waiting at the %s ring: %s",
					r.BundleVersion, RingName(r.Ring), a.Reason),
				Link: "/rollout",
			})
		}
		return a, nil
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

	if !r.AutoPromote {
		// Cautious: every gate passed and a person widens it.
		return a, nil
	}
	// expectedRing is r.Ring: the ring the assessment above judged. A
	// sibling promoter on another replica may have widened the row since;
	// the advance then refuses and its evidence, not this late one's, is
	// what the ring now rests on.
	if _, err := s.db.AdvanceRollout(ctx, r.TenantID, r.ID, r.Ring, s.now()); err != nil {
		if errors.Is(err, store.ErrStaleRollout) {
			return a, nil
		}
		return a, fmt.Errorf("rollout: advance: %w", err)
	}
	if s.onAdvance != nil {
		s.onAdvance(r.TenantID, r.BundleVersion)
	}
	return a, nil
}

// Run promotes eligible rollouts until ctx ends.
//
// Safe on every replica: AdvanceRollout takes a row lock and guards on the
// ring the assessment was made on, so a promoter on one replica cannot widen
// a ring its sibling on the other already moved past.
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
			switch {
			case assessment.AwaitingApproval:
				// A cautious ring that passed: a person widens it.
			case assessment.AwaitingDevices:
				// I7: below the reporting floor, so it waits for a person (or
				// for more pinned devices) rather than widening on its own.
			case assessment.Promote:
				log.Info("rollout promoted",
					"tenant", r.TenantID, "bundle_version", r.BundleVersion,
					"from_ring", r.Ring, "reason", assessment.Reason)
			case assessment.Hold, assessment.OutsideWindow, !assessment.Soaked:
				// Held (Promote announced it once) or still soaking: not a
				// halt. This branch used to announce "Rollout halted" for
				// every minute of every soak.
			default:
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
		// "pilot", the word the console and the Devices page use for the
		// hand-picked first ring; the constant keeps its older name.
		return "pilot"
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
