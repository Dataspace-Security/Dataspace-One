package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ringSummary describes one ring to the console.
type ringSummary struct {
	Ring    int16  `json:"ring"`
	Name    string `json:"name"`
	Devices int    `json:"devices"`
	Pinned  int    `json:"pinned"`
}

type rolloutSummary struct {
	store.Rollout
	RingName string `json:"ring_name"`
	// RollbackTo is the version a Roll back would restore, for a rollout
	// that is moving or halted and has an earlier version to go back to.
	RollbackTo *int64 `json:"rollback_to,omitempty"`
}

type rolloutStatusResponse struct {
	// Active is the rollout still moving through the rings, if there is one.
	Active *rolloutSummary `json:"active,omitempty"`
	// Assessment is why the active rollout is or is not about to widen. Absent
	// when nothing is rolling.
	Assessment *rollout.Assessment `json:"assessment,omitempty"`
	// Rolling is every rollout still moving, newest first, each with its own
	// assessment. The tenant-wide bundle and each device group roll
	// independently; Active and Assessment are the first of these, kept for
	// API clients written before groups rolled on their own.
	Rolling []activeRollout  `json:"rolling"`
	Rings   []ringSummary    `json:"rings"`
	Recent  []rolloutSummary `json:"recent"`
	// Enforcement is the kill switch, returned here so the console can render
	// the rollout page as one picture of what the fleet is currently doing.
	Enforcement store.EnforcementState `json:"enforcement"`
	// CanPromote is whether the caller holds rollout.manage, the permission
	// the promote and halt endpoints require.
	CanPromote bool `json:"can_promote"`
}

type activeRollout struct {
	rolloutSummary
	Assessment *rollout.Assessment `json:"assessment,omitempty"`
}

// handleRolloutStatus is the one read the rollout page needs.
//
// It bundles the active rollout, its promotion assessment, the ring
// distribution, and the kill switch into a single response on purpose: these
// are read together during an incident, and four round trips during an incident
// is four chances to see a half-updated picture.
func (s *Server) handleRolloutStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	counts, err := s.db.RingCounts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rings := make([]ringSummary, 0, len(counts))
	for _, c := range counts {
		rings = append(rings, ringSummary{
			Ring: c.Ring, Name: rollout.RingName(c.Ring),
			Devices: c.Devices, Pinned: c.Pinned,
		})
	}

	recent, err := s.db.ListRollouts(r.Context(), tenantID, 20)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := rolloutStatusResponse{Rings: rings, Recent: make([]rolloutSummary, 0, len(recent))}
	for _, rec := range recent {
		out.Recent = append(out.Recent, rolloutSummary{Rollout: rec, RingName: rollout.RingName(rec.Ring),
			RollbackTo: s.rollbackTarget(r, tenantID, rec)})
	}

	// A missing enforcement row would be a broken tenant, but the rollout page
	// is exactly what someone opens when things are broken. Report what can be
	// read rather than failing the whole page.
	if state, err := s.db.Enforcement(r.Context(), tenantID); err == nil {
		out.Enforcement = state
	} else {
		s.log.Warn("could not read the enforcement switch", "err", err)
	}

	rolling, err := s.db.ActiveRollouts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out.Rolling = make([]activeRollout, 0, len(rolling))
	for _, active := range rolling {
		a := activeRollout{rolloutSummary: rolloutSummary{Rollout: active,
			RingName: rollout.RingName(active.Ring), RollbackTo: s.rollbackTarget(r, tenantID, active)}}
		if s.rollouts != nil {
			assessment, err := s.rollouts.Assess(r.Context(), active)
			if err != nil {
				s.log.Warn("could not assess a rollout", "err", err, "rollout_id", active.ID)
			} else {
				a.Assessment = &assessment
			}
		}
		out.Rolling = append(out.Rolling, a)
	}
	if len(out.Rolling) > 0 {
		first := out.Rolling[0]
		out.Active = &first.rolloutSummary
		out.Assessment = first.Assessment
	}

	// Whether this caller may promote or halt: the console shows "Promote
	// now" only to someone the promote endpoint would not refuse. Reading it
	// is not an attempt, so it is not audited as a denial.
	if p, err := tenancy.FromContext(r.Context()); err == nil {
		if set, _, err := s.effectivePermissions(r.Context(), p); err == nil {
			out.CanPromote = set.Has(rbac.RolloutManage)
		} else {
			s.log.Warn("could not read the caller's permissions", "err", err)
		}
	}

	writeJSON(w, r, http.StatusOK, out)
}

// handlePromoteRollout widens a rollout by hand.
//
// The health gate still applies. A manual promote is for the case where an
// operator is watching and does not want to wait out the soak -- it is not a
// way to push a bundle that the fleet's own telemetry says is breaking
// machines. Overriding that is what the force flag is for, and it is recorded
// as an override in the audit log.
func (s *Server) handlePromoteRollout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.rollouts == nil {
		writeError(w, r, http.StatusServiceUnavailable, "staged rollout is not configured")
		return
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}

	var req struct {
		// Force skips the health gate. Deliberately not "skip_soak": waiting is
		// cheap to override, and ignoring crash telemetry is not.
		Force bool `json:"force"`
		// Reason is why the person promoted by hand, recorded on the audit
		// row (and, past the pilot ring under the second-person gate, as the
		// approval request's reason).
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reason, ok := promoteReason(w, r, req.Reason)
	if !ok {
		return
	}
	if reason != "" && strings.TrimSpace(r.Header.Get("X-Change-Reason")) == "" {
		r.Header.Set("X-Change-Reason", reason)
	}

	// By id, not "the active rollout": a device group's rollout moves on its
	// own and must be promotable while the tenant-wide one is also rolling.
	active, err := s.db.RolloutByID(r.Context(), p.TenantID, id)
	if err == nil && active.Status == store.RolloutStatusPaused {
		// Refused before the second-person gate: a paused rollout is not
		// widened by anyone, so there is nothing to approve yet.
		writeError(w, r, http.StatusConflict, pausedRefusal(active))
		return
	}
	if err != nil || active.Status != "rolling" {
		writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
		return
	}
	// gaps-p8 (GC6): widening past the pilot ring may need a second person.
	if s.gateWiden(w, r, p, active) {
		return
	}

	assessment, err := s.rollouts.Assess(r.Context(), active)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !req.Force {
		// A freeze holds a promote by hand whatever the ring is waiting for
		// (its soak, reporting devices, or a person), and only force
		// overrides it. Assess reads the window only for a ring that would
		// otherwise widen, so a ring still soaking or below the reporting
		// floor is checked here.
		win, err := s.db.GetRolloutWindow(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if now := time.Now(); win.FreezeUntil != nil && now.Before(*win.FreezeUntil) {
			_, why, _ := win.Allows(now)
			writeError(w, r, http.StatusConflict, why)
			return
		}
	}

	if !assessment.Promote && assessment.OutsideWindow && !assessment.Frozen {
		// The window keeps automatic promotion to hours someone is
		// watching. Someone promoting by hand is watching.
		assessment.Promote = true
		assessment.Reason = "promoted by " + p.Email + " outside the promotion window"
	}
	if !assessment.Promote && !assessment.Soaked {
		// Not soaked is a "not yet", so a plain promote overrides it: the
		// operator is the evidence in that case.
		assessment.Promote = true
		assessment.Reason = "promoted by " + p.Email + " before the soak elapsed"
	}
	if !assessment.Promote && assessment.AwaitingDevices {
		// A ring below the reporting floor (rollout.MinReportingForAutoPromote)
		// does not advance on its own, and this is the designed way out of
		// it, not an override of a failed gate, so a plain promote with no
		// force flag: the operator promoting is the evidence, as with an
		// unelapsed soak.
		assessment.Promote = true
		assessment.Reason = "promoted by " + p.Email + " with too few reporting devices to advance on its own"
	}
	if !assessment.Promote && !req.Force {
		writeError(w, r, http.StatusConflict, assessment.Reason)
		return
	}

	// active.Ring is the ring the assessment above was made on: if a sibling
	// operator widened the rollout between the read and this call, the advance
	// is refused and the operator re-assesses the new ring instead of
	// widening it on the strength of evidence for a ring it no longer holds.
	// The reason goes on the rollout history's promote row too (0278).
	ring, err := s.db.AdvanceRollout(store.WithMoveNote(r.Context(), reason), p.TenantID, id, active.Ring, time.Now())
	if err != nil {
		if errors.Is(err, store.ErrNoRollout) {
			writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
			return
		}
		if errors.Is(err, store.ErrStaleRollout) {
			writeError(w, r, http.StatusConflict, "the rollout moved on while this was being assessed; check its ring and promote again")
			return
		}
		if errors.Is(err, store.ErrRolloutPaused) {
			writeError(w, r, http.StatusConflict, pausedRefusal(active))
			return
		}
		s.fail(w, r, err)
		return
	}

	if s.bundles != nil {
		s.bundles.Notifier().NotifyTenant(p.TenantID, active.BundleVersion)
	}

	detail := map[string]any{
		"bundle_version":   active.BundleVersion,
		"from_ring":        active.Ring,
		"to_ring":          ring,
		"forced":           req.Force,
		"outside_window":   assessment.OutsideWindow,
		"awaiting_devices": assessment.AwaitingDevices,
		"health":           assessment.Health,
	}
	if reason != "" {
		detail["reason"] = reason
	}
	s.auditOn(r, p, "rollout.promote", "rollout", id.String(), detail)

	writeJSON(w, r, http.StatusOK, map[string]any{
		"ring":      ring,
		"ring_name": rollout.RingName(ring),
		"reason":    assessment.Reason,
	})
}

// maxPromoteReason is the longest reason a promote records.
const maxPromoteReason = 500

// promoteReason trims a promote's reason and enforces its length. ok is false
// after an error has been written.
func promoteReason(w http.ResponseWriter, r *http.Request, reason string) (string, bool) {
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > maxPromoteReason {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("the reason is longer than %d characters", maxPromoteReason))
		return "", false
	}
	return reason, true
}

// handlePromoteRolloutThroughRings widens a rollout through every remaining
// ring in one action, after its pilot ring has passed: the same permission as
// a promote by hand (rollout.manage) and no force flag. It stops at the first
// ring a freeze, a closed promotion window, a failed health check or the
// impact gate holds (rollout.Service.PromoteThroughRings), and answers where
// it stopped and why. 409 when it could not widen even the first ring.
func (s *Server) handlePromoteRolloutThroughRings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.rollouts == nil {
		writeError(w, r, http.StatusServiceUnavailable, "staged rollout is not configured")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}
	var req struct {
		// Reason is why the person widened every remaining ring, recorded
		// on the audit row.
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reason, ok := promoteReason(w, r, req.Reason)
	if !ok {
		return
	}
	walk, active, err := s.rollouts.PromoteThroughRings(store.WithMoveNote(r.Context(), reason), p.TenantID, id)
	switch {
	case errors.Is(err, store.ErrNoRollout):
		writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
		return
	case errors.Is(err, store.ErrStaleRollout):
		writeError(w, r, http.StatusConflict, "the rollout moved on while this was being assessed; check its ring and promote again")
		return
	case errors.Is(err, store.ErrRolloutPaused):
		writeError(w, r, http.StatusConflict, pausedRefusal(active))
		return
	case errors.Is(err, rollout.ErrPilotNotPassed), errors.Is(err, rollout.ErrAtLastRing):
		writeError(w, r, http.StatusConflict, err.Error())
		return
	case errors.Is(err, rollout.ErrWalkBlocked):
		writeError(w, r, http.StatusConflict, walk.StopReason)
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}

	if s.bundles != nil {
		s.bundles.Notifier().NotifyTenant(p.TenantID, active.BundleVersion)
	}
	allDetail := map[string]any{
		"bundle_version": active.BundleVersion,
		"from_ring":      walk.FromRing,
		"to_ring":        walk.Ring,
		"steps":          walk.Steps,
		"stopped":        walk.Stopped,
		"stop_reason":    walk.StopReason,
	}
	if reason != "" {
		allDetail["reason"] = reason
	}
	s.auditOn(r, p, "rollout.promote_all", "rollout", id.String(), allDetail)
	writeJSON(w, r, http.StatusOK, walk)
}

// pausedRefusal is the answer to a promote of a paused rollout.
func pausedRefusal(ro store.Rollout) string {
	return fmt.Sprintf("v%d's rollout is paused at the %s ring; resume it before promoting it",
		ro.BundleVersion, rollout.RingName(ro.Ring))
}

// moveReason reads the required reason of a pause or a resume: trimmed, not
// empty, at most maxPromoteReason characters. ok is false after an error has
// been written.
func moveReason(w http.ResponseWriter, r *http.Request, verb string) (string, bool) {
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return "", false
		}
	}
	reason, ok := promoteReason(w, r, req.Reason)
	if !ok {
		return "", false
	}
	if reason == "" {
		writeError(w, r, http.StatusBadRequest, "a reason is required to "+verb+" a rollout")
		return "", false
	}
	return reason, true
}

// handlePauseRollout stops a rolling rollout widening until someone resumes
// it (0279): the temporary stop, beside Halt's one-way one.
//
// Nothing moves on a pause: every ring it reached keeps its bundle, and its
// soak clock stops, so the paused time is not counted towards the ring's
// soak. The promoter leaves it alone, and a promote is refused until it is
// resumed. Rollout.manage, like halt, and never behind a second person: it is
// a safety action, and making it wait for an approver would defeat it. The
// reason is required, and is recorded on the audit row and the rollout
// history's pause row.
func (s *Server) handlePauseRollout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}
	reason, ok := moveReason(w, r, "pause")
	if !ok {
		return
	}

	ro, err := s.db.PauseRollout(store.WithMoveNote(r.Context(), reason), p.TenantID, id, reason, time.Now())
	switch {
	case errors.Is(err, store.ErrRolloutPaused):
		writeError(w, r, http.StatusConflict, "this rollout is already paused")
		return
	case errors.Is(err, store.ErrNoRollout):
		writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}

	soakLeft := int(max(rollout.SoakFor(ro)-ro.SoakElapsed(time.Now()), 0) / time.Second)
	s.auditOn(r, p, "rollout.pause", "rollout", id.String(), map[string]any{
		"reason":                 reason,
		"bundle_version":         ro.BundleVersion,
		"ring":                   ro.Ring,
		"ring_name":              rollout.RingName(ro.Ring),
		"soak_remaining_seconds": soakLeft,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":    store.RolloutStatusPaused,
		"ring":      ro.Ring,
		"ring_name": rollout.RingName(ro.Ring),
		"reason":    reason,
	})
}

// handleResumeRollout puts a paused rollout back to rolling, at the ring it
// was paused at, with its soak carrying on from where it stood (0279).
//
// The same permission as a promote, and the same second-person gate: where
// widening past the pilot ring needs an approver, so does resuming a rollout
// paused there (gateResume). The reason is required and recorded on the
// audit row and the history's resume row. A halted rollout is refused: a
// halt is one-way.
func (s *Server) handleResumeRollout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}
	reason, ok := moveReason(w, r, "resume")
	if !ok {
		return
	}

	before, err := s.db.RolloutByID(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoRollout) {
		writeError(w, r, http.StatusNotFound, "no such rollout")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch before.Status {
	case store.RolloutStatusPaused:
	case "rolling":
		writeError(w, r, http.StatusConflict, "this rollout is not paused")
		return
	case "halted":
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"v%d's rollout is halted, and a halt cannot be resumed; roll back or publish again", before.BundleVersion))
		return
	default:
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"v%d's rollout is %s, so there is nothing to resume", before.BundleVersion, before.Status))
		return
	}
	if s.gateResume(w, r, p, before, reason) {
		return
	}

	ro, err := s.db.ResumeRollout(store.WithMoveNote(r.Context(), reason), p.TenantID, id, time.Now())
	switch {
	case errors.Is(err, store.ErrRolloutNotPaused):
		writeError(w, r, http.StatusConflict, "this rollout is not paused")
		return
	case errors.Is(err, store.ErrNoRollout):
		writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "rollout.resume", "rollout", id.String(), map[string]any{
		"reason":         reason,
		"bundle_version": ro.BundleVersion,
		"ring":           ro.Ring,
		"ring_name":      rollout.RingName(ro.Ring),
		"paused_seconds": max(ro.PausedSeconds-before.PausedSeconds, 0),
		"pause_reason":   before.PauseReason,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":    "rolling",
		"ring":      ro.Ring,
		"ring_name": rollout.RingName(ro.Ring),
	})
}

// handleHaltRollout stops a rollout where it stands, for good: a halted
// rollout is never resumed (Pause is the temporary stop). A paused rollout
// can be halted too.
//
// Halting does not recall the bundle from the rings it already reached. Pulling
// it back means pushing another change to machines that are, so far as anyone
// knows, fine -- see store.HaltRollout.
func (s *Server) handleHaltRollout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reason := req.Reason
	if reason == "" {
		reason = "halted by " + p.Email
	}

	if err := s.db.HaltRollout(r.Context(), p.TenantID, id, reason); err != nil {
		if errors.Is(err, store.ErrNoRollout) {
			writeError(w, r, http.StatusNotFound, "no such rollout is in progress")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.notify.Emit(r.Context(), p.TenantID, notify.RolloutHalted, notify.Payload{
		Title: "Rollout halted",
		Body:  "Halted by " + p.Email + ": " + reason,
		Link:  "/rollout",
	})

	s.auditOn(r, p, "rollout.halt", "rollout", id.String(), map[string]any{"reason": reason})
	s.webhooks.Emit(r.Context(), p.TenantID, webhooks.EventRolloutHalted, map[string]any{
		"rollout_id": id.String(), "reason": reason, "halted_by": p.Email,
		"link": s.webhooks.Link("/rollout"),
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"status": "halted", "reason": reason})
}

// handleGetEnforcement reports the kill switch. Readable by any role: an
// auditor needs to be able to see that enforcement was off, and when.
func (s *Server) handleGetEnforcement(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	state, err := s.db.Enforcement(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, state)
}

// handleSetEnforcement is the kill switch (ADR-0004 §4).
//
// Turning enforcement off is an emergency action, so it is not gated on
// anything that could itself be broken: no policy recompilation, no bundle
// publish, no rollout. It writes one column, and every agent picks it up on its
// next heartbeat. Turning it back on is the same switch, which is what keeps
// the recovery path as short as the panic path.
func (s *Server) handleSetEnforcement(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.EnforcementKillSw)
	if !ok {
		return
	}

	var req struct {
		Disabled bool   `json:"disabled"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Disabled && req.Reason == "" {
		// Not bureaucracy: the reason is what the next person on the incident
		// reads when they find enforcement off and have to decide whether it is
		// safe to turn back on.
		writeError(w, r, http.StatusBadRequest, "a reason is required when disabling enforcement")
		return
	}

	// The emergency stop is a step-up action, and a service-account token
	// reaches it only as an owner-role token carrying protection:disable
	// (requireProtectionStepUp). Turning enforcement back on never is, so
	// recovery stays as short as ever.
	if req.Disabled && !s.requireProtectionStepUp(w, r, p, "enforcement.disable") {
		return
	}

	// Only the disable direction can be put behind a second person. Turning
	// enforcement back on is never gated, so recovery stays as short as ever.
	if req.Disabled && s.gateChange(w, r, p, store.ChangeActionEnforcementDisable,
		enforcementParams{Reason: req.Reason}, req.Reason) {
		return
	}

	if err := s.db.SetEnforcement(r.Context(), p.TenantID, req.Disabled, req.Reason, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}

	if req.Disabled {
		s.notify.Emit(r.Context(), p.TenantID, notify.EnforcementDisabled, notify.Payload{
			Title: "Emergency stop engaged",
			Body: p.Email + " engaged the emergency stop: " + req.Reason +
				". Agents stop blocking on their next heartbeat and keep reporting.",
			Link: "/",
		})
	}

	action := "enforcement.enable"
	if req.Disabled {
		action = "enforcement.disable"
	}
	s.auditOn(r, p, action, "tenant", p.TenantID.String(), map[string]any{"reason": req.Reason})

	s.log.Warn("enforcement switch changed",
		"tenant", p.TenantID, "disabled", req.Disabled, "by", p.Email, "reason", req.Reason)
	if req.Disabled {
		// Turning it back on is not announced: the notice is for the state
		// somebody outside the console needs to know about at once.
		s.webhooks.Emit(r.Context(), p.TenantID, webhooks.EventEnforcementDisabled, map[string]any{
			"reason": req.Reason, "disabled_by": p.Email, "link": s.webhooks.Link("/"),
		})
	}

	state, err := s.db.Enforcement(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, state)
}

// handlePinDeviceRing nominates a device to a ring by hand.
//
// This is how the internal ring gets its members: someone picks the machines
// that can afford a bad day. Pinning also survives re-enrollment, so a pilot
// machine stays a pilot machine after a reinstall.
func (s *Server) handlePinDeviceRing(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}

	deviceID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}

	var req struct {
		Ring int16 `json:"ring"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	if err := s.db.PinDeviceRing(r.Context(), p.TenantID, deviceID, req.Ring); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		// PinDeviceRing rejects an out-of-range ring before it touches the
		// database, and that is a client error, not ours.
		if req.Ring < 0 || req.Ring > store.MaxRing {
			writeError(w, r, http.StatusBadRequest, "ring must be between 0 and 4")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.pin_ring", "device", deviceID.String(), map[string]any{"ring": req.Ring})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ring":      req.Ring,
		"ring_name": rollout.RingName(req.Ring),
		"pinned":    true,
	})
}

// handleUnpinDeviceRing takes a device back out of the pilot group.
//
// It returns to its derived ring rather than staying where it was pinned:
// otherwise every machine ever nominated as a pilot leaves a permanent dent in
// the ring shares the promoter reasons about.
func (s *Server) handleUnpinDeviceRing(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}

	deviceID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}

	ring, err := s.db.UnpinDeviceRing(r.Context(), p.TenantID, deviceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.unpin_ring", "device", deviceID.String(), map[string]any{"ring": ring})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ring":      ring,
		"ring_name": rollout.RingName(ring),
		"pinned":    false,
	})
}

// adminOr403 is the guard every mutating rollout endpoint shares. These all
// change what a fleet enforces, which is the admin's call and nobody else's.
func (s *Server) adminOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	if !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false
	}
	return p, true
}
