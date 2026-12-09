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
	// MinReportingDevices is how many devices must have taken the bundle
	// before the crash, timeout, shim and resource rates below are judged.
	// Below it (but at or above MinReportingForAutoPromote) a ring passes on
	// its soak alone.
	MinReportingDevices = 3

	// MinReportingForAutoPromote is how many of a ring's devices must have
	// reported on the bundle within its soak before the ring widens on its
	// own. An empty or one-device pilot ring waits for a person to promote
	// it by hand instead: one machine, or none, is too little to trust a
	// timer with. A later ring needs this many, or all of its devices when it
	// has fewer, and is skipped when it has none (ReportingFloor). Agent
	// updates (internal/server/agentupdate) and fleet-ring patch deployments
	// (internal/server/patch) use the same floor.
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
	// Paused: a person paused the rollout (store.PauseRollout). It does not
	// widen, its soak clock is stopped (SoakRemaining says how much is
	// left), and it moves again only when someone resumes it.
	Paused bool `json:"paused,omitempty"`
	// SoakRemaining is the current ring's soak still to serve, in seconds;
	// zero once it has soaked. Frozen while paused.
	SoakRemaining int `json:"soak_remaining_seconds"`
	// AwaitingDevices: the ring has soaked, but fewer than
	// MinReportingForAutoPromote of its devices reported on the bundle (or
	// none is in it at all), so it will not advance on its own. Not a
	// failure: a person promotes it by hand, or more devices report, and it
	// moves.
	AwaitingDevices bool `json:"awaiting_devices"`
	// ReportingNeeded is the ring's reporting floor (ReportingFloor): how
	// many of its devices must report before it widens on its own.
	ReportingNeeded int `json:"reporting_needed"`
	// Skipped: a ring after the pilot with no devices in it, passed without
	// a soak (Promote is set; the window and a cautious speed still apply).
	// The promoter records the skip in the audit log.
	Skipped bool `json:"skipped,omitempty"`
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
	r, err := s.WithRingGate(ctx, r)
	if err != nil {
		return Assessment{}, err
	}
	a, err := s.assess(ctx, r)
	if err != nil || a.Paused || !a.Promote || r.Speed == SpeedEmergency {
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
	// The soak does not count paused time (0279): SoakElapsed takes every
	// paused stretch off, and stands still while the rollout is paused.
	elapsed := r.SoakElapsed(now)
	remaining := max(soak-elapsed, 0)
	a := Assessment{
		Ring:          r.Ring,
		Soaked:        elapsed >= soak,
		SoakEndsAt:    r.RingEnteredAt.Add(soak + time.Duration(r.PausedSeconds)*time.Second),
		SoakRemaining: int(remaining.Round(time.Second) / time.Second),
	}
	if r.PausedAt != nil {
		// While paused the end is not a fixed time: it is however much is
		// left, counted from whenever the rollout is resumed.
		a.SoakEndsAt = now.Add(remaining)
	}

	health, err := s.db.HealthForRing(ctx, r.TenantID, r.DeviceGroupID, r.Ring, r.BundleVersion,
		now.Add(-2*time.Hour))
	if err != nil {
		return Assessment{}, fmt.Errorf("rollout: read ring health: %w", err)
	}
	a.Health = health

	// Paused by a person: nothing widens, holds or halts it until it is
	// resumed. The health above is still read, so the console shows how the
	// ring is doing while it waits.
	if r.Status == store.RolloutStatusPaused {
		a.Paused = true
		if a.Soaked {
			a.Reason = fmt.Sprintf("paused at the %s ring; its soak was already over", RingName(r.Ring))
		} else {
			a.Reason = fmt.Sprintf("paused at the %s ring with %s of its soak left; the soak clock is stopped until it is resumed",
				RingName(r.Ring), SoakWords(remaining))
		}
		return a, nil
	}

	// A ring after the pilot with no devices in it has nothing to soak and
	// nobody to report, so it is skipped rather than left waiting for a
	// person; the pilot ring is never skipped. A ring a person held stays
	// held.
	floor, skip := ReportingFloor(r.Ring == store.RingInternal, health.Devices)
	a.ReportingNeeded = floor
	if skip && r.HeldAt == nil {
		a.Soaked, a.Promote, a.Skipped = true, true, true
		a.Reason = fmt.Sprintf("no devices in the %s ring, so there is nothing to soak", RingName(r.Ring))
		if !r.AutoPromote {
			a.AwaitingApproval = true
			a.Reason += " — waiting for someone to widen it"
		}
		return a, nil
	}

	if !a.Soaked {
		a.Reason = "soaking for another " + SoakWords(remaining)
		return a, nil
	}

	// A person already put this ring on hold: an override refresh
	// (internal/server/bundle's RefreshOverrides) re-signs the bundle under a
	// new version but keeps the ring clock, and health and impact are read per
	// version -- so the refreshed row starts with OnVersion zero, and neither
	// the reporting floor below nor the "too few to judge" branch after it may
	// turn that into anything but the hold it was. Only a person
	// (AdvanceRollout) widens it again, which is what "re-soak the affected
	// scope" means here.
	if health.OnVersion < MinReportingDevices && r.HeldAt != nil {
		a.Hold = true
		a.Reason = fmt.Sprintf("still held for a person: the refreshed bundle has %d device(s) on it, "+
			"too few to re-judge, and a held ring is not widened on soak time alone", health.OnVersion)
		return a, nil
	}

	// A ring widens on its own only when at least its reporting floor
	// (ReportingFloor: MinReportingForAutoPromote, or every device of a later
	// ring smaller than that) of its devices have reported on THIS bundle.
	// Being on the bundle is itself a report made inside this ring's soak: a
	// ring can fetch the
	// bundle only once the rollout has entered it, and bundle_version comes
	// from the device's own heartbeat; the heartbeat also has to be recent
	// (the last two hours, the same window Reporting uses), so a device that
	// took the bundle and went dark is not counted. An empty ring, or one whose single
	// device is all the evidence there is, used to pass on time alone, so the
	// first publish to a tenant with an empty pilot ring went everywhere in
	// minutes. Now it waits here for a person (the promote endpoint) or for
	// more devices. A device that lands later in a ring the rollout already
	// passed still just receives the bundle: LatestBundleForRing serves every
	// ring at or below the rollout's.
	//
	// An emergency publish is exempt: it exists to reach a fleet that has to
	// be blocked now, has no soak, and was already approved by a second
	// person. The health gate still applies to it.
	if r.Speed != SpeedEmergency && health.ReportingOnVersion < floor {
		a.AwaitingDevices = true
		a.Reason = AwaitingDevicesReason(RingName(r.Ring), health.Devices, health.ReportingOnVersion, floor,
			"device", "on this bundle", "manual promote")
		return a, nil
	}

	// Two reporting devices, but fewer than MinReportingDevices on the bundle,
	// is too small a sample for a crash rate. Time served plus the reporting
	// floor above is the evidence available, so take it.
	if health.OnVersion < MinReportingDevices {
		a.Promote = true
		if r.Speed == SpeedEmergency {
			a.Reason = fmt.Sprintf("only %d device(s) on this version — too few to judge, promoting on soak time alone (emergency rollout)",
				health.OnVersion)
		} else {
			// Reached only with the floor met on THIS version (also after an
			// override refresh, which re-signs under a new version), so it is
			// never soak time alone.
			a.Reason = fmt.Sprintf("only %d device(s) on this version — too few to judge; the reporting floor of %d on this bundle is met",
				health.OnVersion, floor)
		}
		return a, nil
	}

	if why := healthFailure(health); why != "" {
		a.Reason = why
		return a, nil
	}

	a.Promote = true
	a.Reason = fmt.Sprintf("%d device(s) healthy on this bundle", health.OnVersion)
	return s.withImpact(ctx, r, a, now)
}

// healthFailure is why a ring's agent health fails the thresholds, or "" when
// it passes or fewer than MinReportingDevices devices are on the bundle (too
// small a sample to judge).
func healthFailure(health store.RingHealth) string {
	if health.OnVersion < MinReportingDevices {
		return ""
	}
	if rate := float64(health.CrashedDevices) / float64(health.OnVersion); rate > MaxCrashRate {
		return fmt.Sprintf("%.0f%% of devices on this bundle have crashed (limit %.0f%%)",
			rate*100, MaxCrashRate*100)
	}
	if rate := float64(health.VerdictTimeouts) / float64(health.OnVersion); rate > MaxVerdictTimeoutRate {
		return fmt.Sprintf("%.1f verdict timeouts per device (limit %.1f) — the shim is failing open",
			rate, MaxVerdictTimeoutRate)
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
			return fmt.Sprintf(
				"only %d of %d devices set to enforce have an attached shim (%.0f%%, floor %.0f%%) "+
					"— this ring has not tested enforcement",
				health.Blocking, health.Enforcing, rate*100, MinEnforcingRate*100)
		}
	}
	if health.MaxRSSBytes > MaxRSSBytes {
		return fmt.Sprintf("an agent reached %d MB of memory (limit %d MB)",
			health.MaxRSSBytes>>20, MaxRSSBytes>>20)
	}
	if health.AvgCPUPercent > MaxCPUPercent {
		return fmt.Sprintf("average CPU is %.1f%% (limit %.1f%%)",
			health.AvgCPUPercent, MaxCPUPercent)
	}
	return ""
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
	// The ring's gate setting (gates.go) decides whether this rollout widens
	// on its own here; Assess applies it too, and applying it twice is the
	// same as once.
	r, err := s.WithRingGate(ctx, r)
	if err != nil {
		return Assessment{}, err
	}
	a, err := s.Assess(ctx, r)
	if err != nil {
		return Assessment{}, err
	}
	if a.Paused {
		// A person paused it: nothing here widens, holds or halts it. The
		// promoter does not read paused rollouts at all; this covers a
		// caller holding a row read before the pause.
		return a, nil
	}
	if a.OutsideWindow {
		// Waiting for the window or the end of a freeze: not a failure.
		return a, nil
	}
	if a.AwaitingDevices {
		// Too few reporting devices is neither a failure nor a hold: the ring
		// waits for a person to promote it, or for more devices to report.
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
		// Cautious: every gate passed and a person widens it. Say so once
		// per ring (gaps-p3, GA3): the claim makes every later pass, and
		// every other replica, stay quiet about the same wait.
		key := fmt.Sprintf("%s:%d", r.ID, r.Ring)
		if s.notifier == nil {
			return a, nil
		}
		if claimed, err := s.db.ClaimNotification(ctx, r.TenantID, string(notify.RolloutWaiting), key); err == nil && claimed {
			s.notifier.Emit(ctx, r.TenantID, notify.RolloutWaiting, notify.Payload{
				Title: fmt.Sprintf("Bundle v%d is waiting at the %s ring", r.BundleVersion, RingName(r.Ring)),
				Body:  "every gate passed · promote it when you are ready",
				Link:  "/rollout",
			})
		}
		return a, nil
	}
	// expectedRing is r.Ring: the ring the assessment above judged. A
	// sibling promoter on another replica may have widened the row since;
	// the advance then refuses and its evidence, not this late one's, is
	// what the ring now rests on.
	to, err := s.db.AdvanceRollout(ctx, r.TenantID, r.ID, r.Ring, s.now())
	if err != nil {
		if errors.Is(err, store.ErrStaleRollout) {
			return a, nil
		}
		return a, fmt.Errorf("rollout: advance: %w", err)
	}
	if a.Skipped {
		// The audit row is the record that nothing soaked here: the ring
		// widened with no device to judge it by.
		if err := s.auditSkip(ctx, r, to); err != nil {
			return a, fmt.Errorf("rollout: audit skipped ring: %w", err)
		}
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
		// is what decides (an emergency publish has no soak at all), and a
		// cautious or unsoaked ring is still halted on bad health.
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
			case assessment.Paused:
				// Paused after it was read: left alone until resumed.
			case assessment.AwaitingApproval:
				// A cautious ring that passed: a person widens it.
			case assessment.AwaitingDevices:
				// Below the reporting floor: it waits for a person, or for
				// more devices to report, rather than widening on its own.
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

// SoakWords is a remaining soak time as people write it: "30 min",
// "1 h 5 min", "2 h", "1 d 3 h" -- not Go's "30m0s", which reached the
// console as the reason a ring was waiting. Rounded to the minute; anything
// under a minute reads "under a minute".
func SoakWords(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	if m < 1 {
		return "under a minute"
	}
	days, hours, mins := m/(24*60), (m/60)%24, m%60
	parts := []string{}
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d d", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d h", hours))
	}
	if mins > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%d min", mins))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%d d", days)
	}
	return strings.Join(parts, " ")
}

// RingName is the operator-facing label for a ring.
//
// A name only: the ring sizes (1/10/50% unless the tenant set its own, 0415)
// are cutoffs on a hash of the device id
// (store.ringCutoffs), not each ring's share of a fleet, which with a small
// fleet can be far from them. The console shows the real share beside it.
func RingName(ring int16) string {
	switch ring {
	case store.RingInternal:
		// "pilot", the word the console and the Devices page use for the
		// hand-picked first ring; the constant keeps its older name.
		return "pilot"
	case store.RingCanary:
		return "canary"
	case store.RingEarly:
		return "early"
	case store.RingBroad:
		return "broad"
	case store.RingGeneral:
		return "general"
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

	sizes, err := s.db.RingSizesOf(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	assigned := 0
	for _, d := range devices {
		if err := s.db.SetDerivedRing(ctx, tenantID, d.ID, store.RingForSizes(d.ID, sizes)); err != nil {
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
