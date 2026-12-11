// Package agentupdate rolls a new agent binary out to a tenant's fleet the
// way a policy bundle rolls out: ring by ring, soaking in each, widening only
// while the devices that took it stay healthy, halting on its own when they
// do not, and rolling back to the version before on request.
//
// The control plane decides which version each ring is offered and signs
// what it offers; the agent (internal/agent/selfupdate) decides whether it
// will take it, downloads and verifies it, swaps it in and restarts.
package agentupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Soak is how long an agent version holds in a ring before it may widen at
// standard or cautious speed. Twice a policy bundle's: a new binary has to
// restart on the ring's devices before there is anything to measure, and a
// bad one fails by going quiet, which takes time to see.
const Soak = time.Hour

// SilentAfter is how long a device that said it was restarting into the new
// version may stay unheard from before it counts as silent. The agent's
// heartbeat is a minute, and a service manager restarts it within one; twenty
// minutes is a machine whose new binary never checked in, not a slow one.
const SilentAfter = 20 * time.Minute

// PromoteInterval is how often the promoter looks at rolling updates.
const PromoteInterval = time.Minute

// Health thresholds. Crossing any of them halts the update, once at least
// MinTaken devices in the ring have tried the version: below that a ring can
// neither fail nor pass on evidence, and promotes on its soak alone, as a
// policy rollout does.
const (
	MinTaken = 3
	// MaxCrashRate is the share of devices on the version that may have
	// recorded a crash. It also has to be worse than the same ring's devices
	// on other versions: an update is halted for making things worse, not
	// for inheriting a crash it did not cause.
	MaxCrashRate = 0.05
	// MaxFailedRate is the share that may report the update failed --
	// including a new binary that did not stay up and was swapped back.
	MaxFailedRate = 0.10
	// MaxSilentRate is the share that may have gone quiet restarting into it.
	MaxSilentRate = 0.10
	// MaxVerdictTimeoutRate is verdict timeouts per device on the version: a
	// shim that stops getting answers is failing open.
	MaxVerdictTimeoutRate = 2.0
	// MaxVerdictOverloadRate is saturated-engine (overload) fail-opens per
	// device on the version: the decision queue is full and the engine lets
	// operations through without deciding them. The whole ring is failing
	// open, so it holds a promotion just like timeouts.
	MaxVerdictOverloadRate = 2.0
)

var (
	// ErrNotConfigured means the server has no agent releases to offer or no
	// key to sign an offer with.
	ErrNotConfigured = errors.New("agentupdate: agent self-update is not configured on this server")
	// ErrDowngrade is a start with a version older than the fleet's.
	ErrDowngrade = errors.New("agentupdate: that version is older than the one the fleet is on; roll back instead")
	// ErrBetaOnStable is a start with a beta-channel release in a workspace
	// on the stable channel (PRD 31).
	ErrBetaOnStable = errors.New("agentupdate: that release is on the beta channel and this workspace is on stable")
	// ErrAlreadyEverywhere is a start with the version every ring is on.
	ErrAlreadyEverywhere = errors.New("agentupdate: every ring is already on that version")
	// ErrNothingToRollBack is a rollback with nothing earlier to go back to.
	ErrNothingToRollBack = errors.New("agentupdate: there is no earlier version to roll back to")
	// ErrNewerExists is a rollback of an update something newer replaced.
	ErrNewerExists = errors.New("agentupdate: a newer update has started since; roll that one back instead")
	// ErrBadSpeed is a speed that is not standard, cautious or emergency.
	ErrBadSpeed = errors.New("agentupdate: speed must be standard, cautious or emergency")
	// ErrUnhealthy is a promote by hand of a ring that failed its health
	// check, without force.
	ErrUnhealthy = errors.New("agentupdate: the ring failed its health check")
	// ErrFrozen is a promote by hand during a promotion freeze, without force.
	ErrFrozen = errors.New("agentupdate: promotion is frozen")
)

// Signer signs an update descriptor under the tenant's bundle signing key,
// the key every agent pinned at enrolment. bundle.Service implements it.
type Signer interface {
	SignAgentUpdate(ctx context.Context, tenantID uuid.UUID, payload []byte) ([]byte, error)
}

// Clock is the time source; tests move it.
type Clock func() time.Time

// Service runs agent update rollouts.
type Service struct {
	db       *store.DB
	catalog  *Catalog
	signer   Signer
	now      Clock
	notifier *notify.Service
}

// New builds the service. catalog or signer may be nil, in which case
// reading works and starting an update reports ErrNotConfigured.
func New(db *store.DB, catalog *Catalog, signer Signer, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, catalog: catalog, signer: signer, now: now}
}

// WithNotifier makes an automatic halt announce itself. Nil-safe.
func (s *Service) WithNotifier(n *notify.Service) *Service {
	s.notifier = n
	return s
}

// Catalog is the releases the server can offer; nil when none.
func (s *Service) Catalog() *Catalog { return s.catalog }

// Configured reports whether an update can be started at all.
func (s *Service) Configured() bool { return s.catalog != nil && s.signer != nil }

// Assessment is whether a ring may widen, and why.
type Assessment struct {
	Ring   int16                 `json:"ring"`
	Health store.AgentRingHealth `json:"health"`
	// Promote is true when the ring may widen now.
	Promote bool `json:"promote"`
	// Unhealthy is true when the ring failed its health check: the promoter
	// halts the update.
	Unhealthy bool `json:"unhealthy"`
	Soaked    bool `json:"soaked"`
	// SoakEndsAt is when the current ring's soak ends.
	SoakEndsAt time.Time `json:"soak_ends_at"`
	// AwaitingApproval is a cautious update whose ring passed and is waiting
	// for a person to widen it.
	AwaitingApproval bool `json:"awaiting_approval"`
	// AwaitingDevices: the ring has soaked, but fewer than
	// rollout.MinReportingForAutoPromote of its devices reported running the
	// version, so it does not widen on its own. A person promotes it by hand
	// (PromoteByHand), or more devices report.
	AwaitingDevices bool `json:"awaiting_devices"`
	// ReportingNeeded is the ring's reporting floor (rollout.ReportingFloor).
	ReportingNeeded int `json:"reporting_needed"`
	// Skipped: a ring after the pilot with no devices in it, passed without
	// a soak (Promote is set; the window and a cautious speed still apply).
	// The promoter records the skip in the audit log.
	Skipped       bool       `json:"skipped,omitempty"`
	OutsideWindow bool       `json:"outside_window,omitempty"`
	Frozen        bool       `json:"frozen,omitempty"`
	WindowOpensAt *time.Time `json:"window_opens_at,omitempty"`
	// Reason is written for the operator reading it.
	Reason string `json:"reason"`
}

// Judge applies the health thresholds to a ring. ok is false, with a reason,
// when the version is making the ring worse. A ring fewer than MinTaken of
// whose devices have tried the version always passes.
func Judge(h store.AgentRingHealth) (ok bool, reason string) {
	taken := h.Taken()
	if taken < MinTaken {
		return true, ""
	}
	if h.Failed > 0 {
		if rate := float64(h.Failed) / float64(taken); rate > MaxFailedRate {
			return false, fmt.Sprintf("%d of %d devices that tried this version report the update failed or did not stay up (%.0f%%, limit %.0f%%)",
				h.Failed, taken, rate*100, MaxFailedRate*100)
		}
	}
	if h.Silent > 0 {
		if rate := float64(h.Silent) / float64(taken); rate > MaxSilentRate {
			return false, fmt.Sprintf("%d of %d devices restarted into this version and have not checked in for %s (%.0f%%, limit %.0f%%)",
				h.Silent, taken, SilentAfter, rate*100, MaxSilentRate*100)
		}
	}
	if h.OnVersion > 0 {
		rate := float64(h.CrashedDevices) / float64(h.OnVersion)
		baseline := 0.0
		if h.Others > 0 {
			baseline = float64(h.OthersCrashed) / float64(h.Others)
		}
		if rate > MaxCrashRate && rate > baseline {
			return false, fmt.Sprintf("%.0f%% of devices on this version have crashed (limit %.0f%%; %.0f%% on other versions in this ring)",
				rate*100, MaxCrashRate*100, baseline*100)
		}
		if t := float64(h.VerdictTimeouts) / float64(h.OnVersion); t > MaxVerdictTimeoutRate {
			return false, fmt.Sprintf("%.1f verdict timeouts per device on this version (limit %.1f) — the shim is failing open",
				t, MaxVerdictTimeoutRate)
		}
		// An overload is the same protection-off state, one step worse:
		// the engine was not late on a decision, it could not take one.
		// Older servers store no overload figure, so a zero never holds a
		// ring that would otherwise promote.
		if o := float64(h.VerdictOverloads) / float64(h.OnVersion); o > MaxVerdictOverloadRate {
			return false, fmt.Sprintf("%.1f verdict overloads per device on this version (limit %.1f) — the decision engine is saturated and failing open",
				o, MaxVerdictOverloadRate)
		}
	}
	return true, ""
}

func soakFor(u store.AgentUpdateRollout) time.Duration {
	if u.SoakSeconds != nil {
		return time.Duration(*u.SoakSeconds) * time.Second
	}
	return Soak
}

// Assess judges whether a rolling update's current ring may widen.
func (s *Service) Assess(ctx context.Context, u store.AgentUpdateRollout) (Assessment, error) {
	return s.assess(ctx, nil, u)
}

// assess is the read-only judgement Assess makes; when tx is non-nil every
// read runs inside the transaction the caller holds, so a ring judged under
// it advances under the same one.
func (s *Service) assess(ctx context.Context, tx pgx.Tx, u store.AgentUpdateRollout) (Assessment, error) {
	now := s.now()
	soak := soakFor(u)
	a := Assessment{
		Ring:       u.Ring,
		Soaked:     u.SoakElapsed(now) >= soak,
		SoakEndsAt: now.Add(soak - u.SoakElapsed(now)),
	}
	var h store.AgentRingHealth
	var err error
	if tx == nil {
		h, err = s.db.AgentRingHealthFor(ctx, u.TenantID, u.Ring, u.Version, now.Add(-SilentAfter), u.RingEnteredAt)
	} else {
		h, err = s.db.AgentRingHealthForTx(ctx, tx, u.TenantID, u.Ring, u.Version, now.Add(-SilentAfter), u.RingEnteredAt)
	}
	if err != nil {
		return Assessment{}, fmt.Errorf("agentupdate: read ring health: %w", err)
	}
	a.Health = h

	// Health first, and whether or not the soak is over: a ring whose
	// devices are failing to come back is evidence now, and soaking on
	// for the rest of the hour would only reach more of them.
	if ok, why := Judge(h); !ok {
		a.Unhealthy = true
		a.Reason = why
		return a, nil
	}
	// Devices that went quiet restarting into the version are counted even
	// once quarantined (Silent), so a ring is empty only with neither.
	floor, skip := rollout.ReportingFloor(u.Ring == store.RingInternal, max(h.Devices, h.Silent))
	a.ReportingNeeded = floor
	switch {
	case skip:
		// A ring after the pilot with no devices: nothing to soak and nobody
		// to report, so it is skipped (the pilot ring never is).
		a.Soaked, a.Promote, a.Skipped = true, true, true
		a.Reason = fmt.Sprintf("no devices in the %s ring, so there is nothing to soak", rollout.RingName(u.Ring))
	case !a.Soaked:
		a.Reason = "soaking for another " + rollout.SoakWords(soak-u.SoakElapsed(now))
		return a, nil
	case u.Speed != rollout.SpeedEmergency && h.Reporting < floor:
		// The policy rollout's reporting floor: a ring widens on its own
		// only once its floor (two, or every device of a smaller later
		// ring) of its devices have checked in running the version since
		// the update entered it. An empty ring used to
		// pass at once, so the first update reached the whole fleet with
		// no pilot at all. Emergency speed is exempt, as for a policy
		// publish. A device that lands later in a ring the update has
		// passed is still offered it (AgentUpdateCheckIn offers whatever
		// has reached the device's ring).
		a.AwaitingDevices = true
		a.Reason = rollout.AwaitingDevicesReason(rollout.RingName(u.Ring), h.Devices, h.Reporting, floor,
			"device", "running "+u.Version, "manual promote")
		return a, nil
	case h.Taken() < MinTaken:
		a.Promote = true
		a.Reason = fmt.Sprintf("only %d device(s) here have taken %s — too few to judge, promoting on soak time alone",
			h.Taken(), u.Version)
	default:
		a.Promote = true
		a.Reason = fmt.Sprintf("%d device(s) healthy on %s", h.OnVersion, u.Version)
	}
	if h.Managed > 0 {
		// Not evidence either way: they take the version from their
		// package repository, whenever that carries it.
		a.Reason += fmt.Sprintf("; %d updated by package manager", h.Managed)
	}

	if !u.AutoPromote {
		a.AwaitingApproval = true
		a.Reason += " — waiting for someone to widen it"
	}
	if u.Speed == rollout.SpeedEmergency {
		return a, nil
	}
	var w store.RolloutWindow
	if tx == nil {
		w, err = s.db.GetRolloutWindow(ctx, u.TenantID)
	} else {
		w, err = s.db.GetRolloutWindowTx(ctx, tx, u.TenantID)
	}
	if err != nil {
		return Assessment{}, fmt.Errorf("agentupdate: read promotion window: %w", err)
	}
	if ok, why, next := w.Allows(now); !ok {
		a.Promote = false
		a.OutsideWindow = true
		a.Frozen = w.FreezeUntil != nil && now.Before(*w.FreezeUntil)
		if !next.IsZero() {
			a.WindowOpensAt = &next
		}
		a.Reason = fmt.Sprintf("ready to widen (%s), but %s", a.Reason, why)
	}
	return a, nil
}

// Start begins rolling version out from the pilot ring.
func (s *Service) Start(ctx context.Context, tenantID uuid.UUID, version, speed string, by *uuid.UUID) (store.AgentUpdateRollout, error) {
	u, err := s.PrepareStart(ctx, tenantID, version, speed, by)
	if err != nil {
		return store.AgentUpdateRollout{}, err
	}
	return s.db.CreateAgentUpdate(ctx, u, nil)
}

// PrepareStart does every read and the signing a start needs and returns the
// rollout ready to be written, without writing it: it validates the speed,
// loads and checks the release, refuses a downgrade or a repeat, and draws and
// signs the sequence number. It runs those on its own connections, so a
// handler may open one tenant transaction afterwards and land the row and the
// audit line that records it together (P1-1): the sequence draw and the write
// are then one step apart, and a start that fails to commit has simply
// consumed a number the tenant will not see, which the design already allows.
func (s *Service) PrepareStart(ctx context.Context, tenantID uuid.UUID, version, speed string, by *uuid.UUID) (store.AgentUpdateRollout, error) {
	if !s.Configured() {
		return store.AgentUpdateRollout{}, ErrNotConfigured
	}
	if !rollout.ValidSpeed(speed) {
		return store.AgentUpdateRollout{}, ErrBadSpeed
	}
	if speed == "" {
		speed = rollout.SpeedStandard
	}
	rel, err := s.catalog.Release(version)
	if err != nil {
		return store.AgentUpdateRollout{}, err
	}
	if err := rel.Verify(); err != nil {
		return store.AgentUpdateRollout{}, err
	}
	if rel.Channel == ChannelBeta {
		channel, err := s.db.ReleaseChannel(ctx, tenantID)
		if err != nil {
			return store.AgentUpdateRollout{}, err
		}
		if channel != ChannelBeta {
			return store.AgentUpdateRollout{}, ErrBetaOnStable
		}
	}

	previous, everywhere, err := s.generalVersion(ctx, tenantID)
	if err != nil {
		return store.AgentUpdateRollout{}, err
	}
	if everywhere && previous == version {
		return store.AgentUpdateRollout{}, ErrAlreadyEverywhere
	}
	if agentversion.Older(version, previous) {
		return store.AgentUpdateRollout{}, ErrDowngrade
	}

	descriptor, signature, seq, err := s.sign(ctx, tenantID, version, false, rel.Files)
	if err != nil {
		return store.AgentUpdateRollout{}, err
	}
	u := store.AgentUpdateRollout{
		TenantID: tenantID, Version: version, Ring: store.RingInternal, Status: "rolling",
		Speed: speed, Files: rel.Files, Descriptor: descriptor, Signature: signature, StartedBy: by,
		Seq: seq,
	}
	if previous != "" && previous != version {
		u.PreviousVersion = &previous
	}
	soak := int(Soak / time.Second)
	switch speed {
	case rollout.SpeedCautious:
		u.AutoPromote, u.SoakSeconds = false, &soak
	case rollout.SpeedEmergency:
		zero := 0
		u.AutoPromote, u.SoakSeconds = true, &zero
	default:
		u.AutoPromote, u.SoakSeconds = true, &soak
	}
	return u, nil
}

// StartTx opens the rolling row inside a transaction the caller holds, so
// the update and the audit row that records it commit or roll back together
// (P1-1). The row is already prepared (PrepareStart), so this is the write
// step only.
func (s *Service) StartTx(ctx context.Context, tx pgx.Tx, u store.AgentUpdateRollout) (store.AgentUpdateRollout, error) {
	return s.db.CreateAgentUpdateTx(ctx, tx, u, nil)
}

// generalVersion is the version the general ring is on: the newest update
// that reached it (everywhere true), or failing that the version most of the
// fleet reports.
func (s *Service) generalVersion(ctx context.Context, tenantID uuid.UUID) (string, bool, error) {
	u, err := s.db.AgentUpdateTargetForRing(ctx, tenantID, store.MaxRing)
	if err == nil {
		return u.Version, true, nil
	}
	if !errors.Is(err, store.ErrNoAgentUpdate) {
		return "", false, err
	}
	v, err := s.db.FleetAgentVersion(ctx, tenantID)
	return v, false, err
}

// sign draws the next update sequence number and signs a descriptor that
// carries it, so the order of starts and rollbacks is part of what the agent
// verifies: it refuses an offer numbered at or below the highest it has acted
// on, which is what keeps a replayed old rollback from downgrading it.
func (s *Service) sign(ctx context.Context, tenantID uuid.UUID, version string, rollback bool, files map[string]string) ([]byte, []byte, int64, error) {
	if files == nil {
		files = map[string]string{}
	}
	seq, err := s.db.NextAgentUpdateSeq(ctx, tenantID)
	if err != nil {
		return nil, nil, 0, err
	}
	payload, err := json.Marshal(protocol.AgentUpdateDescriptor{
		Purpose: protocol.AgentUpdatePurpose, TenantID: tenantID.String(),
		Version: version, Rollback: rollback, Seq: seq, IssuedAt: s.now().UTC(), Files: files,
	})
	if err != nil {
		return nil, nil, 0, err
	}
	sig, err := s.signer.SignAgentUpdate(ctx, tenantID, payload)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("agentupdate: sign: %w", err)
	}
	return payload, sig, seq, nil
}

// Promote is the promoter's step for one rolling update: auto-pause it if its
// ring is unhealthy, widen it if the ring passed and it widens on its own.
func (s *Service) Promote(ctx context.Context, u store.AgentUpdateRollout) (Assessment, error) {
	a, err := s.Assess(ctx, u)
	if err != nil {
		return Assessment{}, err
	}
	if a.Unhealthy {
		// ADR-0011 says patching fails safe: an unhealthy ring pauses, not
		// halts, so the devices it reached keep the new version and a person
		// can resume once the health picture clears. The failure threshold is
		// recorded as the reason; the rollout UI shows the pause chip.
		if err := s.db.PauseAgentUpdate(ctx, u.TenantID, u.ID, fmt.Sprintf("auto-pause: %s", a.Reason)); err != nil {
			return a, fmt.Errorf("agentupdate: pause: %w", err)
		}
		s.notifier.Emit(ctx, u.TenantID, notify.RolloutHalted, notify.Payload{
			Title: "Agent update paused",
			Body: fmt.Sprintf("Agent %s health checks failed at the %s ring: %s. The update is paused; resume it once the devices are healthy.",
				u.Version, rollout.RingName(u.Ring), a.Reason),
			Link: "/rollout",
		})
		return a, nil
	}
	if !a.Promote || !u.AutoPromote {
		return a, nil
	}
	// expectedRing is u.Ring: the ring the assessment above judged. A sibling
	// promoter on another replica may have widened the row since; the advance
	// then refuses and its evidence, not this late one's, is what the ring now
	// rests on.
	to, err := s.db.AdvanceAgentUpdate(ctx, u.TenantID, u.ID, u.Ring, s.now())
	if err != nil {
		if errors.Is(err, store.ErrStaleAgentUpdate) {
			return a, nil
		}
		if errors.Is(err, store.ErrAgentUpdateHeld) {
			// The workspace holds updates at the pilot ring (gaps-p8, GC5):
			// nothing to do until it resumes.
			a.Promote = false
			a.Reason = "held: agent updates are held at the pilot ring until the workspace resumes them"
			return a, nil
		}
		return a, fmt.Errorf("agentupdate: advance: %w", err)
	}
	if a.Skipped {
		if err := s.auditSkip(ctx, u, to); err != nil {
			return a, fmt.Errorf("agentupdate: audit skipped ring: %w", err)
		}
	}
	return a, nil
}

// auditSkip records a ring the promoter skipped because no device is in it.
func (s *Service) auditSkip(ctx context.Context, u store.AgentUpdateRollout, to int16) error {
	detail, err := json.Marshal(map[string]any{
		"reason":     rollout.SkippedNoDevices,
		"ring":       u.Ring,
		"ring_name":  rollout.RingName(u.Ring),
		"to_ring":    to,
		"rollout_id": u.ID.String(),
		"version":    u.Version,
	})
	if err != nil {
		return err
	}
	_, err = s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: u.TenantID, OccurredAt: s.now(), ActorEmail: rollout.SkippedBy,
		Action: "agent_update.ring_skipped", TargetType: "agent_update", TargetID: u.ID.String(),
		Detail: detail,
	})
	return err
}

// PromoteThroughRings widens a rolling update ring by ring through every
// remaining ring, up to and into the general ring, where it soaks and
// completes as usual. Like PromoteByHand, an unfinished soak, too few
// reporting devices and a cautious speed do not stop it; it stops at the
// first ring where the promotion window is frozen or closed or the ring
// fails its health check, and says which. There is no force: overriding a
// failed check or a freeze is a per-ring promote.
//
// Only after the pilot ring has passed (rollout.ErrPilotNotPassed).
func (s *Service) PromoteThroughRings(ctx context.Context, tenantID, id uuid.UUID) (rollout.Walk, store.AgentUpdateRollout, error) {
	var walk rollout.Walk
	var u store.AgentUpdateRollout
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		walk, u, err = s.PromoteThroughRingsTx(ctx, tx, tenantID, id)
		return err
	})
	return walk, u, err
}

// PromoteThroughRingsTx is the walk under a transaction the caller holds:
// every window read, ring judgement, and advance in the walk runs on that
// one transaction, so a console handler that records the act on the audit
// chain does it in the same transaction (P1-1), and a walk that is refused
// part-way rolls its earlier advances back with it.
func (s *Service) PromoteThroughRingsTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (rollout.Walk, store.AgentUpdateRollout, error) {
	u, err := s.db.AgentUpdateByIDTx(ctx, tx, id)
	if err != nil {
		return rollout.Walk{}, u, err
	}
	if u.Status != "rolling" {
		return rollout.Walk{}, u, store.ErrNoAgentUpdate
	}
	if u.Ring <= store.RingInternal {
		return rollout.Walk{}, u, rollout.ErrPilotNotPassed
	}
	if u.Ring >= store.MaxRing {
		return rollout.Walk{}, u, rollout.ErrAtLastRing
	}
	walk := rollout.Walk{FromRing: int(u.Ring), Ring: int(u.Ring), RingName: rollout.RingName(u.Ring)}
	for u.Ring < store.MaxRing {
		now := s.now()
		w, err := s.db.GetRolloutWindowTx(ctx, tx, tenantID)
		if err != nil {
			return walk, u, fmt.Errorf("agentupdate: read promotion window: %w", err)
		}
		if why, frozen := rollout.WindowStop(w, now); why != "" {
			walk.Stop(rollout.RingName(u.Ring), why, frozen)
			break
		}
		a, err := s.assess(ctx, tx, u)
		if err != nil {
			return walk, u, err
		}
		if a.Unhealthy {
			walk.Stop(rollout.RingName(u.Ring), a.Reason, false)
			break
		}
		ring, err := s.db.AdvanceAgentUpdateTx(ctx, tx, tenantID, id, u.Ring, now)
		if err != nil {
			if errors.Is(err, store.ErrAgentUpdateHeld) {
				walk.Stop(rollout.RingName(u.Ring), "agent updates are held at the pilot ring; switch Security controls back to Automatic first", false)
				break
			}
			if len(walk.Steps) > 0 && errors.Is(err, store.ErrStaleAgentUpdate) {
				walk.Stop(rollout.RingName(u.Ring), "the update moved on while this was being done", false)
				break
			}
			return walk, u, err
		}
		walk.Step(int(u.Ring), int(ring), rollout.RingName(u.Ring), rollout.RingName(ring))
		u.Ring, u.RingEnteredAt = ring, now
	}
	return walk, u, walk.Err()
}

// PromoteByHand widens a rolling update now. Not soaked, outside the window,
// waiting for approval and too few reporting devices (AwaitingDevices) are
// all "not yet", which the person promoting overrides; a failed health check
// or a freeze needs force.
func (s *Service) PromoteByHand(ctx context.Context, tenantID, id uuid.UUID, force bool) (Assessment, int16, error) {
	var a Assessment
	var ring int16
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, ring, err = s.PromoteByHandTx(ctx, tx, tenantID, id, force)
		return err
	})
	return a, ring, err
}

// PromoteByHandTx runs the whole promote under a transaction the caller holds:
// the row read, the ring's health judgement, and the advance all run on that
// one transaction, so a handler that records the act on the audit chain does
// it in the same transaction (P1-1), and a ring judged here is widened under
// the very same lock.
func (s *Service) PromoteByHandTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, force bool) (Assessment, int16, error) {
	u, err := s.db.AgentUpdateByIDTx(ctx, tx, id)
	if err != nil {
		return Assessment{}, 0, err
	}
	if u.Status != "rolling" {
		return Assessment{}, 0, store.ErrNoAgentUpdate
	}
	a, err := s.assess(ctx, tx, u)
	if err != nil {
		return Assessment{}, 0, err
	}
	if a.Unhealthy && !force {
		return a, 0, fmt.Errorf("%w: %s", ErrUnhealthy, a.Reason)
	}
	if !force {
		// A freeze holds a promote by hand whatever the ring is waiting for
		// (its soak, reporting devices, or a person). Assess reads the
		// window only for a ring that would otherwise widen, so read it here.
		w, err := s.db.GetRolloutWindowTx(ctx, tx, tenantID)
		if err != nil {
			return a, 0, fmt.Errorf("agentupdate: read promotion window: %w", err)
		}
		if now := s.now(); w.FreezeUntil != nil && now.Before(*w.FreezeUntil) {
			_, why, _ := w.Allows(now)
			return a, 0, fmt.Errorf("%w: %s", ErrFrozen, why)
		}
	}
	// u.Ring, not the row's ring when the advance lands: a second operator
	// may have widened it while this assessment was in flight, and the
	// advance must then be a refusal, not a skip of a freshly entered ring.
	ring, err := s.db.AdvanceAgentUpdateTx(ctx, tx, tenantID, id, u.Ring, s.now())
	return a, ring, err
}

// Halt stops a rolling update where it is.
func (s *Service) Halt(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return s.db.HaltAgentUpdate(ctx, tenantID, id, reason)
}

// HaltTx stops a rolling update where it is, inside a transaction the caller
// holds, so a handler can record the halt on the audit chain in the same
// transaction (P1-1).
func (s *Service) HaltTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, reason string) error {
	return s.db.HaltAgentUpdateTx(ctx, tx, tenantID, id, reason)
}

// PauseTx pauses a rolling update where it is, inside a transaction the caller
// holds, so a handler can record the pause on the audit chain in the same
// transaction. The rings it reached keep the version.
func (s *Service) PauseTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, reason string) error {
	return s.db.PauseAgentUpdateTx(ctx, tx, id, reason, s.now())
}

// ResumeTx puts a paused update back to rolling at the same ring.
func (s *Service) ResumeTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	return s.db.ResumeAgentUpdateTx(ctx, tx, id, s.now())
}

// Rollback sends every ring back to the version the update replaced. The
// update is closed as rolled_back and a rollback row, complete at every ring,
// offers the earlier version with a signed rollback flag: the one offer an
// agent accepts that is older than what it runs.
func (s *Service) Rollback(ctx context.Context, tenantID, id uuid.UUID, by *uuid.UUID) (store.AgentUpdateRollout, error) {
	u, row, err := s.PrepareRollback(ctx, tenantID, id, by)
	if err != nil {
		return store.AgentUpdateRollout{}, err
	}
	return s.db.CreateAgentUpdate(ctx, row, &u.ID)
}

// PrepareRollback does every read and the signing a rollback needs, on its
// own connections, and returns the two pieces the write step needs: the update
// being rolled back (whose row must close) and the signed rollback row ready
// to be written. It writes nothing, so a handler opens one tenant transaction
// afterwards and lands the rollback row, the close of the original, and the
// audit line that records them together (P1-1).
func (s *Service) PrepareRollback(ctx context.Context, tenantID, id uuid.UUID, by *uuid.UUID) (store.AgentUpdateRollout, store.AgentUpdateRollout, error) {
	if s.signer == nil {
		return store.AgentUpdateRollout{}, store.AgentUpdateRollout{}, ErrNotConfigured
	}
	u, err := s.db.AgentUpdateByID(ctx, tenantID, id)
	if err != nil {
		return store.AgentUpdateRollout{}, store.AgentUpdateRollout{}, err
	}
	if u.Rollback || u.PreviousVersion == nil || *u.PreviousVersion == "" {
		return u, store.AgentUpdateRollout{}, ErrNothingToRollBack
	}
	switch u.Status {
	case "rolling", "paused", "halted", "complete":
	default:
		return u, store.AgentUpdateRollout{}, ErrNothingToRollBack
	}
	recent, err := s.db.ListAgentUpdates(ctx, tenantID, 100)
	if err != nil {
		return u, store.AgentUpdateRollout{}, err
	}
	if len(recent) > 0 && recent[0].ID != u.ID {
		return u, store.AgentUpdateRollout{}, ErrNewerExists
	}

	target := *u.PreviousVersion
	files := s.filesFor(target, recent)
	descriptor, signature, seq, err := s.sign(ctx, tenantID, target, true, files)
	if err != nil {
		return u, store.AgentUpdateRollout{}, err
	}
	bad := u.Version
	row := store.AgentUpdateRollout{
		TenantID: tenantID, Version: target, PreviousVersion: &bad, Rollback: true,
		Ring: store.MaxRing, Status: "complete", Speed: u.Speed, AutoPromote: true,
		Files: files, Descriptor: descriptor, Signature: signature, StartedBy: by, Seq: seq,
	}
	return u, row, nil
}

// RollbackTx writes the prepared rollback row and closes the original update,
// inside a transaction the caller holds, so the rollback and the audit row
// that records it commit or roll back together (P1-1).
func (s *Service) RollbackTx(ctx context.Context, tx pgx.Tx, u, row store.AgentUpdateRollout) (store.AgentUpdateRollout, error) {
	return s.db.CreateAgentUpdateTx(ctx, tx, row, &u.ID)
}

// filesFor finds the sums for a version being rolled back to: the release on
// disk if the server still has it, else whatever an earlier update of the
// same version signed. Empty when neither: agents then restore the previous
// binary they kept.
func (s *Service) filesFor(version string, recent []store.AgentUpdateRollout) map[string]string {
	if s.catalog != nil {
		if rel, err := s.catalog.Release(version); err == nil && rel.Verify() == nil {
			return rel.Files
		}
	}
	for _, r := range recent {
		if r.Version == version && len(r.Files) > 0 {
			return r.Files
		}
	}
	return map[string]string{}
}

// Run promotes and halts rolling updates until ctx ends. Safe on every
// replica: AdvanceAgentUpdate takes a row lock and guards on the ring the
// assessment was made on, so a late promoter on one replica cannot widen a
// ring its sibling on the other already moved past.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(PromoteInterval)
	defer ticker.Stop()
	auto := time.NewTicker(AutoInterval)
	defer auto.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-auto.C:
			// Automatic agent updates (auto.go): start what was published,
			// then let the promoter below widen it like any other.
			s.AutoUpdate(ctx, log)
			continue
		case <-ticker.C:
		}
		rolling, err := s.db.AgentUpdateRolloutsToPromote(ctx)
		if err != nil {
			log.Warn("could not read agent updates", "err", err)
			continue
		}
		for _, u := range rolling {
			a, err := s.Promote(ctx, u)
			switch {
			case err != nil:
				log.Warn("agent update promotion failed", "update", u.ID, "err", err)
			case a.Unhealthy:
				log.Warn("agent update halted", "tenant", u.TenantID, "version", u.Version,
					"ring", u.Ring, "reason", a.Reason)
			case a.Promote && u.AutoPromote:
				log.Info("agent update promoted", "tenant", u.TenantID, "version", u.Version,
					"from_ring", u.Ring, "reason", a.Reason)
			}
		}
	}
}
