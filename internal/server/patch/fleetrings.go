package patch

import (
	"context"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Patch deployments through the fleet rings.
//
// Policy bundles (internal/server/rollout) and agent updates
// (internal/server/agentupdate) already travel the same five rings: a device's
// ring is devices.rollout_ring, pinned by hand for the pilot and derived from a
// stable hash of the device id for the rest. A patch deployment in ring mode
// "fleet" uses those rings too, so a pilot machine is a pilot machine for all
// three, and it is promoted the way they are: a soak per ring, the reporting
// floor (rollout.MinReportingForAutoPromote machines must have reported an
// outcome before a ring widens on its own), a health gate
// (here: the share of the ring that installed, and the failure threshold that
// auto-pauses), the tenant's promotion window and freeze, and the same three
// speeds. What is reused from rollout is the vocabulary and the window, not a
// third promoter: the patch engine already had rings, auto-pause and
// auto-advance, and this adds the time and success-rate gate to it.
//
// Membership is a group token: an endpoint backed by a device in ring k is
// also a member of the group "ring:<name of k>", so the existing ring engine
// (ringFor, the approved scope, overlap checks) needs no second code path, and
// a group-mode deployment may name a fleet ring as one of its groups.

// Ring modes a deployment can have.
const (
	RingModeGroups  = "groups"
	RingModeFleet   = "fleet"
	RingModeServers = "servers"
)

// Promotion defaults.
const (
	// PatchSoak is how long a ring holds a patch at standard or cautious speed
	// before it may widen. A day, because a patch is not proven until the
	// ring's machines have installed it in their window, restarted and been
	// used; a policy bundle soaks 30 minutes and an agent an hour.
	PatchSoak = 24 * time.Hour
	// DefaultMinSuccessPct is the share of a ring's machines that must have
	// installed (inventory-verified, or installed and waiting for a restart)
	// before it widens at standard or cautious speed.
	DefaultMinSuccessPct = 90
	// noRingLimit is the stored auto_ring_limit meaning "every ring".
	noRingLimit = 9
)

// fleetRingNames are the short names behind the "ring:" group tokens, by
// store.Ring* index.
var fleetRingNames = [...]string{"pilot", "canary", "early", "broad", "general"}

// ServerRingGroup is the group token of a machine tagged server.
const ServerRingGroup = "tag:server"

// serverManualSteps is what this deployment does not do. The change record
// carries it so the operator writes those steps down themselves.
const serverManualSteps = "This deployment does not drain clusters, back up databases or change load balancers. For a declared cluster use a rolling run (Settings, Servers), which drains each member through its hook scripts; a database backup stays manual. Record what you do on this change."

// FleetRingGroup is the group token of a fleet ring ("ring:pilot").
func FleetRingGroup(ring int) string {
	if ring < 0 || ring >= len(fleetRingNames) {
		return ""
	}
	return "ring:" + fleetRingNames[ring]
}

// FleetRings is the ring list of a fleet-mode deployment: pilot to general,
// named the way the Rollout page names them.
func FleetRings() []Ring {
	out := make([]Ring, 0, len(fleetRingNames))
	for i := range fleetRingNames {
		out = append(out, Ring{Name: rollout.RingName(int16(i)), Groups: []string{FleetRingGroup(i)}})
	}
	return out
}

// ringGroups is the endpoint's groups plus its fleet ring token.
func (e Endpoint) ringGroups() []string {
	out := make([]string, 0, len(e.Groups)+2)
	out = append(out, e.Groups...)
	if g := FleetRingGroup(e.FleetRing); g != "" {
		out = append(out, g)
	}
	if e.Server {
		out = append(out, ServerRingGroup)
	}
	return out
}

// gated reports whether promotion is decided by the soak/success gate rather
// than by every target of the ring finishing.
func (d Deployment) gated() bool {
	return d.RingMode == RingModeFleet || d.Speed != "" || d.SoakMinutes > 0 || d.MinSuccessPct > 0
}

// ringLimit is the stored auto_ring_limit.
func (n NewDeployment) ringLimit() int {
	if n.AutoRingLimit == nil {
		return noRingLimit
	}
	return *n.AutoRingLimit
}

// applyPromotion fills the ring list of a fleet deployment and the promotion
// settings a speed implies. A group-mode deployment with no speed is left as
// it always was.
func (n *NewDeployment) applyPromotion() []string {
	var errs []string
	switch n.RingMode {
	case "", RingModeGroups:
		n.RingMode = RingModeGroups
	case RingModeFleet:
		n.Rings = FleetRings()
		if n.Speed == "" {
			n.Speed = rollout.SpeedStandard
		}
	case RingModeServers:
		n.Rings = []Ring{{Name: "Servers", Groups: []string{ServerRingGroup}}}
		if n.MaxConcurrent <= 0 {
			n.MaxConcurrent = 1
		}
		if n.WindowStart == "" || n.WindowEnd == "" {
			errs = append(errs, "a server ring needs a maintenance window")
		}
	default:
		errs = append(errs, "ring_mode must be groups, fleet or servers")
	}
	if !rollout.ValidSpeed(n.Speed) {
		errs = append(errs, "speed must be standard, cautious or emergency")
	}
	switch n.Speed {
	case rollout.SpeedStandard, rollout.SpeedCautious:
		if n.SoakMinutes == 0 {
			n.SoakMinutes = int(PatchSoak / time.Minute)
		}
		if n.MinSuccessPct == 0 {
			n.MinSuccessPct = DefaultMinSuccessPct
		}
		// Cautious: every ring waits for a person, as a cautious policy
		// publish does.
		n.AutoAdvance = n.Speed == rollout.SpeedStandard
	case rollout.SpeedEmergency:
		// No ring waits; the failure threshold still auto-pauses it.
		n.SoakMinutes, n.MinSuccessPct, n.AutoAdvance = 0, 0, true
	}
	if n.SoakMinutes < 0 || n.SoakMinutes > 43200 {
		errs = append(errs, "soak_minutes must be 0-43200")
	}
	if n.MinSuccessPct < 0 || n.MinSuccessPct > 100 {
		errs = append(errs, "min_success_pct must be 0-100")
	}
	if n.AutoRingLimit != nil && (*n.AutoRingLimit < 0 || *n.AutoRingLimit > noRingLimit) {
		errs = append(errs, "auto_ring_limit must be 0-9")
	}
	return errs
}

// ringCounts is one ring's targets by outcome.
type ringCounts struct {
	total, skipped, verified, exhausted, unhealthy, lost, restart, unverified int
}

func (c ringCounts) considered() int { return c.total - c.skipped }
func (c ringCounts) bad() int        { return c.exhausted + c.unhealthy + c.lost + c.unverified }

// good is the ring's proven installs. P8: a machine still waiting for its
// restart has not finished the install, so it is not a success for
// promotion; it has reported an outcome (reporting) but not a good one.
func (c ringCounts) good() int { return c.verified }

// reporting is how many machines reported an outcome: proven, waiting for a
// restart, or failed.
func (c ringCounts) reporting() int { return c.verified + c.restart + c.bad() }

// overThreshold is the auto-pause rule: more than maxPct of the ring failed.
func (c ringCounts) overThreshold(maxPct int) bool {
	n := c.considered()
	return n > 0 && c.bad()*100 > maxPct*n
}

// ringCountsFor reads one ring's counts.
func ringCountsFor(ctx context.Context, tx pgx.Tx, d Deployment, ring int) (ringCounts, error) {
	var c ringCounts
	err := tx.QueryRow(ctx, `
		select count(*),
		  coalesce(sum(case when state in ('not_applicable','exception','cancelled') then 1 else 0 end),0),
		  coalesce(sum(case when state = 'verified' then 1 else 0 end),0),
		  coalesce(sum(case when (state = 'failed' and (retry_held or attempts > $1)) or state = 'drifted' then 1 else 0 end),0),
		  coalesce(sum(case when health = 'failed' and state not in ('failed','lost_after_install') then 1 else 0 end),0),
		  coalesce(sum(case when state = 'lost_after_install' then 1 else 0 end),0),
		  coalesce(sum(case when state = 'pending_reboot' then 1 else 0 end),0),
		  coalesce(sum(case when state = 'installed' and detail like $2 and health != 'failed' then 1 else 0 end),0)
		from patch_targets where deployment_id = $3 and ring = $4`,
		d.MaxRetries, unverifiedLike, d.DeploymentID, ring).Scan(&c.total, &c.skipped, &c.verified, &c.exhausted,
		&c.unhealthy, &c.lost, &c.restart, &c.unverified)
	return c, err
}

// Promotion is the promoter's reading of a deployment's current ring.
type Promotion struct {
	Ring     int    `json:"ring"`
	RingName string `json:"ring_name"`
	// Soaked: the ring has held the patch for the soak time.
	Soaked     bool   `json:"soaked"`
	SoakEndsAt string `json:"soak_ends_at,omitempty"`
	// Considered, Succeeded and Failed are the ring's targets that need the
	// patch, have it, and failed; SuccessPct is Succeeded of Considered.
	Considered int `json:"considered"`
	Succeeded  int `json:"succeeded"`
	Failed     int `json:"failed"`
	SuccessPct int `json:"success_pct"`
	// Promote: the ring widens now.
	Promote bool `json:"promote"`
	// AwaitingPerson: a person widens the ring (cautious speed, beyond the
	// last ring an auto-approve rule may reach, or AwaitingDevices).
	AwaitingPerson bool `json:"awaiting_person,omitempty"`
	// Reporting is how many of the ring's machines have reported an outcome
	// for the patch (installed, waiting for a restart, or failed).
	Reporting int `json:"reporting"`
	// AwaitingDevices: the ring has soaked, but fewer than
	// rollout.MinReportingForAutoPromote of its machines reported an
	// outcome, so it does not widen on its own; a person advances it.
	AwaitingDevices bool `json:"awaiting_devices,omitempty"`
	// ReportingNeeded is the ring's reporting floor (rollout.ReportingFloor
	// over the machines in the ring that need the patch).
	ReportingNeeded int `json:"reporting_needed"`
	// Skipped: a ring after the first in which no machine needs the patch
	// (none is in it, or it applies to none), passed without a soak.
	// Promote is set; a cautious speed, the auto-ring limit and the window
	// still apply. The promoter records the skip in the audit log.
	Skipped bool `json:"skipped,omitempty"`
	// OutsideWindow: it passed, but the tenant's promotion window is closed
	// or promotion is frozen.
	OutsideWindow bool   `json:"outside_window,omitempty"`
	Reason        string `json:"reason"`
}

// parseStamp reads one of the patch domain's text timestamps.
func parseStamp(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// assessPromotion decides whether a gated deployment's current ring widens.
// Pure: the counts, the clock and the tenant's window are inputs.
func assessPromotion(d Deployment, c ringCounts, now time.Time, w store.RolloutWindow) Promotion {
	p := Promotion{Ring: d.CurrentRing, Considered: c.considered(), Succeeded: c.good(), Failed: c.bad(),
		Reporting: c.reporting()}
	if d.CurrentRing >= 0 && d.CurrentRing < len(d.Rings) {
		p.RingName = d.Rings[d.CurrentRing].Name
	}
	if d.CurrentRing >= len(d.Rings)-1 {
		p.Reason = "last ring: the deployment completes when every machine in it has finished"
		return p
	}
	soak := time.Duration(d.SoakMinutes) * time.Minute
	entered, ok := parseStamp(d.RingEnteredAt)
	if !ok {
		entered, ok = parseStamp(d.ActivatedAt)
	}
	if !ok {
		entered = now
	}
	end := entered.Add(soak)
	p.SoakEndsAt = end.UTC().Format(time.RFC3339)
	p.Soaked = !now.Before(end)
	if p.Considered > 0 {
		p.SuccessPct = p.Succeeded * 100 / p.Considered
	}

	// The machines of a ring that count are those that need the patch: one
	// it does not apply to will never report an outcome. A ring after the
	// first with none of them is skipped; the first ring never is.
	floor, skip := rollout.ReportingFloor(d.CurrentRing == 0, p.Considered)
	p.ReportingNeeded = floor
	switch {
	case skip:
		p.Soaked, p.Skipped, p.Promote = true, true, true
		p.Reason = fmt.Sprintf("no machine in the %s ring needs the patch, so there is nothing to soak", p.RingName)
	case !p.Soaked:
		p.Reason = fmt.Sprintf("soaking for another %s (%d of %d installed so far)",
			rollout.SoakWords(end.Sub(now)), p.Succeeded, p.Considered)
		return p
	case d.Speed != rollout.SpeedEmergency && p.Reporting < floor:
		// The policy rollout's reporting floor: a ring widens on its own only
		// once its floor (two, or every machine of a smaller later ring that
		// needs the patch) of its machines have reported an outcome for the
		// patch. A ring where no machine needs it (or none is in it) used to
		// pass at once, so a patch reached the wider rings with no pilot
		// evidence at all. Emergency speed is exempt, as for a policy
		// publish. The floor holds only the ring being judged: a machine in
		// a ring the deployment has passed keeps its target and still gets
		// the patch (ensureTarget covers every ring up to the current one,
		// within the approved scope).
		p.AwaitingDevices, p.AwaitingPerson = true, true
		if p.Considered == 0 {
			p.Reason = fmt.Sprintf("no machine in the %s ring needs the patch, so it will not advance on its own; "+
				"it needs %d or more reporting machines, or a manual advance", p.RingName, floor)
		} else {
			p.Reason = rollout.AwaitingDevicesReason(p.RingName, p.Considered, p.Reporting, floor,
				"machine", "on the patch", "manual advance")
		}
		return p
	case p.SuccessPct < d.MinSuccessPct:
		p.Reason = fmt.Sprintf("%d of %d installed (%d%%); %d%% must have it before the next ring",
			p.Succeeded, p.Considered, p.SuccessPct, d.MinSuccessPct)
		return p
	default:
		p.Promote = true
		p.Reason = fmt.Sprintf("%d of %d installed (%d%%) after the soak", p.Succeeded, p.Considered, p.SuccessPct)
	}

	limit := noRingLimit
	if d.AutoRingLimit != nil {
		limit = *d.AutoRingLimit
	}
	switch {
	case !d.AutoAdvance:
		p.Promote, p.AwaitingPerson = false, true
		p.Reason += "; waiting for someone to widen it"
	case d.CurrentRing+1 > limit:
		p.Promote, p.AwaitingPerson = false, true
		p.Reason += fmt.Sprintf("; automatic promotion stops at the %s ring, so a person widens it", d.Rings[min(limit, len(d.Rings)-1)].Name)
	case d.Speed != rollout.SpeedEmergency:
		if ok, why, _ := w.Allows(now); !ok {
			p.Promote, p.OutsideWindow = false, true
			p.Reason = fmt.Sprintf("ready to widen (%s), but %s", p.Reason, why)
		}
	}
	return p
}

// assessTx reads what assessPromotion needs inside the caller's transaction.
func (s *Service) assessTx(ctx context.Context, tx pgx.Tx, d Deployment, c ringCounts) (Promotion, error) {
	var w store.RolloutWindow
	if d.Speed != rollout.SpeedEmergency {
		var err error
		if w, err = store.RolloutWindowTx(ctx, tx); err != nil {
			return Promotion{}, err
		}
	}
	return assessPromotion(d, c, s.now(), w), nil
}

// fillPromotion sets d.Promotion for an active gated deployment.
func (s *Service) fillPromotion(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	if d.State != "active" || !d.gated() {
		return nil
	}
	c, err := ringCountsFor(ctx, tx, *d, d.CurrentRing)
	if err != nil {
		return err
	}
	p, err := s.assessTx(ctx, tx, *d, c)
	if err != nil {
		return err
	}
	d.Promotion = &p
	return nil
}

// pulledDetail prefixes the detail of a target pulled back from an outer ring.
const pulledDetail = "pulled back: "

// restorePulled puts targets pulled back from rings up to ring in the queue
// again when the deployment widens to them once more.
func (s *Service) restorePulled(ctx context.Context, tx pgx.Tx, depID string, ring int) error {
	_, err := tx.Exec(ctx, `
		update patch_targets set state = 'pending', detail = '', updated_at = $3
		where deployment_id = $1 and state = 'cancelled' and ring <= $2`, depID, ring, s.nowStr())
	return err
}

// PullResult is what PullBack did.
type PullResult struct {
	Deployment Deployment `json:"deployment"`
	// Cancelled is how many machines in the outer rings will not get the
	// patch now (they had not started installing).
	Cancelled int `json:"cancelled"`
	// Kept is how many in those rings had already started or finished, and
	// keep what they have; a rollback deployment removes it.
	Kept int `json:"kept"`
}

// PullBack halts a deployment and pulls it back to ring toRing: every machine
// in a later ring that has not started installing is cancelled (a device that
// staged the package is told to drop it on its next sync), the deployment
// pauses at toRing, and resuming and widening again restores the cancelled
// machines to the queue. Installs already running or done are left alone.
func (s *Service) PullBack(ctx context.Context, tenantID uuid.UUID, actor, id string, toRing int, reason string) (PullResult, error) {
	if err := requireReason(reason); err != nil {
		return PullResult{}, err
	}
	var out PullResult
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id); err != nil {
			return err
		}
		d, err := getDeployment(ctx, tx, id)
		if err != nil {
			return err
		}
		if d.State != "active" && d.State != "paused" {
			return errf(ErrConflict, "can only pull back an active or paused deployment (is %s)", d.State)
		}
		if toRing < 0 || toRing >= d.CurrentRing {
			return errf(ErrInvalid, "pull back to a ring before the current one (0-%d)", d.CurrentRing-1)
		}
		now := s.nowStr()
		detail := truncate(fmt.Sprintf("%sthe deployment was pulled back to the %s ring: %s", pulledDetail, d.Rings[toRing].Name, reason), 500)
		tag, err := tx.Exec(ctx, `
			update patch_targets set state = 'cancelled', detail = $3, updated_at = $4
			where deployment_id = $1 and ring > $2
			  and state in ('pending','assigned','downloading','downloaded','staged','deferred')`,
			id, toRing, detail, now)
		if err != nil {
			return err
		}
		out.Cancelled = int(tag.RowsAffected())
		if err := tx.QueryRow(ctx, `
			select count(*) from patch_targets
			where deployment_id = $1 and ring > $2 and state not in ('cancelled','not_applicable','exception')`,
			id, toRing).Scan(&out.Kept); err != nil {
			return err
		}
		stateReason := fmt.Sprintf("pulled back to the %s ring by %s: %s", d.Rings[toRing].Name, actor, reason)
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = 'paused', current_ring = $2, state_reason = $3, updated_at = $4,
				ring_entered_at = $4
			where deployment_id = $1`, id, toRing, truncate(stateReason, 500), now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.pulled_back", ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
			Details: map[string]any{"from_ring": d.CurrentRing, "to_ring": toRing, "ring_name": d.Rings[toRing].Name,
				"cancelled": out.Cancelled, "kept": out.Kept, "reason": reason, "from_state": d.State}}); err != nil {
			return err
		}
		out.Deployment, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	})
	return out, err
}

// PromoteDeployments is the promoter's pass: every active deployment with a
// promotion gate is re-evaluated, so a ring that has soaked widens without
// waiting for a device to report, and its failure threshold is checked. Each
// deployment is its own tenant transaction under a skip-locked row lock, so
// replicas running it at once do not both widen one.
func (s *Service) PromoteDeployments(ctx context.Context) error {
	type ref struct {
		tenantID uuid.UUID
		depID    string
	}
	var refs []ref
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, deployment_id from patch_deployments
			where state = 'active' and (ring_mode = 'fleet' or speed <> '' or soak_minutes > 0 or min_success_pct > 0)`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.tenantID, &r.depID); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, r := range refs {
		var halted *haltNotice
		err := s.db.InTenant(ctx, r.tenantID, func(ctx context.Context, tx pgx.Tx) error {
			halted = nil
			var ring int
			err := tx.QueryRow(ctx, `select current_ring from patch_deployments
				where deployment_id = $1 and state = 'active' for update skip locked`, r.depID).Scan(&ring)
			if noRows(err) {
				return nil // another replica holds it, or it moved on
			}
			if err != nil {
				return err
			}
			if err := s.evaluate(ctx, tx, r.tenantID, r.depID, ring); err != nil {
				return err
			}
			halted, err = s.haltedNotice(ctx, tx, r.depID)
			return err
		})
		if err != nil {
			return fmt.Errorf("patch: promote deployment %s: %w", r.depID, err)
		}
		if halted != nil {
			s.announceHalt(ctx, r.tenantID, *halted)
		}
	}
	return nil
}

// haltNotice is an automatic halt worth telling people about.
type haltNotice struct {
	DeploymentID, Name, Reason string
}

// haltedNotice returns a notice when the deployment is paused by the
// failure threshold right now (it was active when the pass started).
func (s *Service) haltedNotice(ctx context.Context, tx pgx.Tx, depID string) (*haltNotice, error) {
	d, err := getDeployment(ctx, tx, depID)
	if err != nil {
		return nil, err
	}
	if d.State != "paused" || len(d.StateReason) < 11 || d.StateReason[:11] != "auto-pause:" {
		return nil, nil
	}
	return &haltNotice{DeploymentID: d.DeploymentID, Name: d.Name, Reason: d.StateReason}, nil
}

// announceHalt calls the halt hook, if one is set (main.go wires it to the
// notification fan-out as a rollout halt).
func (s *Service) announceHalt(ctx context.Context, tenantID uuid.UUID, n haltNotice) {
	if s.onHalt == nil {
		return
	}
	s.onHalt(ctx, tenantID, "Patch deployment halted",
		fmt.Sprintf("%s stopped widening: %s", n.Name, n.Reason), "/patches/needed?status=failed")
}

// SetHaltHook registers what is told when a deployment auto-pauses during a
// promoter pass. Set once at startup.
func (s *Service) SetHaltHook(f func(ctx context.Context, tenantID uuid.UUID, title, body, link string)) {
	s.onHalt = f
}

// announceLost calls the lost hook, if one is set. main.go wires it to
// notify.Emit so a tenant's observers see the alert.
func (s *Service) announceLost(ctx context.Context, tenantID uuid.UUID, endpointID, depID, detail string) {
	if s.onLost == nil {
		return
	}
	s.onLost(ctx, tenantID, endpointID, depID, detail)
}

// SetLostHook registers what is told when a device is detected lost after
// install. Set once at startup.
func (s *Service) SetLostHook(f func(ctx context.Context, tenantID uuid.UUID, endpointID, depID, detail string)) {
	s.onLost = f
}

// SetAlertHook registers a callback for typed patch alerts (G-70).
func (s *Service) SetAlertHook(f func(ctx context.Context, tenantID uuid.UUID, kind, title, body, link string)) {
	s.onAlert = f
}

// SetEventHook registers what receives structured patch events: the
// automation workflow engine's Fire. Set once at startup.
func (s *Service) SetEventHook(f func(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any)) {
	s.onEvent = f
}

func (s *Service) emitEvent(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any) {
	if s.onEvent == nil {
		return
	}
	s.onEvent(ctx, tenantID, trigger, fields)
}

func (s *Service) emitAlert(ctx context.Context, tenantID uuid.UUID, kind, title, body, link string) {
	if s.onAlert == nil {
		return
	}
	s.onAlert(ctx, tenantID, kind, title, body, link)
}

// AdvanceThroughRings widens an active deployment ring by ring through every
// remaining ring, into its last ring, where it completes as usual. It is a
// person's action, like DeploymentAction's advance: an unfinished soak, the
// success threshold, too few reporting machines and a cautious speed do not
// stop it. It stops at the first ring where the tenant's promotion window is
// frozen or closed, the ring is over its failure threshold, or machines are
// still mid-install, and says which. Each ring passed is audited as
// deployment.advanced, and the whole action as
// deployment.advanced_through_rings.
//
// Only after the first ring has passed (rollout.ErrPilotNotPassed's words).
func (s *Service) AdvanceThroughRings(ctx context.Context, tenantID uuid.UUID, actor, id string) (rollout.Walk, Deployment, error) {
	var (
		walk rollout.Walk
		out  Deployment
	)
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id); err != nil {
			return err
		}
		d, err := s.getDeploymentCounted(ctx, tx, id)
		if err != nil {
			return err
		}
		if d.State != "active" {
			return errf(ErrConflict, "can only advance an active deployment (is %s)", d.State)
		}
		last := len(d.Rings) - 1
		if d.CurrentRing < 1 {
			return errf(ErrConflict, "%s", rollout.ErrPilotNotPassed.Error())
		}
		if d.CurrentRing >= last {
			return errf(ErrConflict, "already on the last ring")
		}
		w, err := store.RolloutWindowTx(ctx, tx)
		if err != nil {
			return err
		}
		walk = rollout.Walk{FromRing: d.CurrentRing, Ring: d.CurrentRing, RingName: d.Rings[d.CurrentRing].Name}
		for d.CurrentRing < last {
			name := d.Rings[d.CurrentRing].Name
			if why, frozen := rollout.WindowStop(w, s.now()); why != "" {
				walk.Stop(name, why, frozen)
				break
			}
			c, err := ringCountsFor(ctx, tx, d, d.CurrentRing)
			if err != nil {
				return err
			}
			if c.overThreshold(d.MaxFailurePct) {
				walk.Stop(name, fmt.Sprintf("%d of %d machines failed, over the %d%% failure threshold",
					c.bad(), c.considered(), d.MaxFailurePct), false)
				break
			}
			var busy int
			if err := tx.QueryRow(ctx, `
				select count(*) from patch_targets
				where deployment_id = $1 and ring = $2
				  and state in ('assigned','downloading','downloaded','staged','deferred','installing')`,
				id, d.CurrentRing).Scan(&busy); err != nil {
				return err
			}
			if busy > 0 {
				walk.Stop(name, fmt.Sprintf("%d machine(s) are still downloading, staged or installing", busy), false)
				break
			}
			from, ring := d.CurrentRing, d.CurrentRing+1
			now := s.nowStr()
			reason := fmt.Sprintf("advanced through the remaining rings by %s", actor)
			if _, err := tx.Exec(ctx, `
				update patch_deployments set current_ring = $2, state_reason = $3, updated_at = $4, ring_entered_at = $4
				where deployment_id = $1 and state = 'active'`, id, ring, reason, now); err != nil {
				return err
			}
			if err := s.restorePulled(ctx, tx, id, ring); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.advanced", ObjectType: "deployment",
				ObjectID: id, PackageID: d.PackageID, Details: map[string]any{"from_ring": from, "ring": ring,
					"ring_name": d.Rings[ring].Name, "through_remaining_rings": true}}); err != nil {
				return err
			}
			d.CurrentRing, d.RingEnteredAt = ring, now
			if err := s.ensureTargetsForDeployment(ctx, tx, tenantID, id); err != nil {
				return err
			}
			walk.Step(from, ring, d.Rings[from].Name, d.Rings[ring].Name)
		}
		if len(walk.Steps) == 0 {
			// Nothing widened: the refusal is the answer, and nothing to audit.
			return errf(ErrConflict, "%s", walk.StopReason)
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.advanced_through_rings",
			ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID, Details: map[string]any{
				"from_ring": walk.FromRing, "to_ring": walk.Ring, "steps": walk.Steps,
				"stopped": walk.Stopped, "stop_reason": walk.StopReason}}); err != nil {
			return err
		}
		if err := s.evaluate(ctx, tx, tenantID, id, -1); err != nil {
			return err
		}
		out, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	})
	return walk, out, err
}
