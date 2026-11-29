package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Agent self-update, on the Publish & rollout page: which agent versions the
// fleet runs ring by ring, and an agent version rolled out through the same
// rings as policy (internal/server/agentupdate). Read by anyone who can read
// rollouts; changed with the same permission as a policy rollout, and every
// change audited.

type agentUpdateRow struct {
	store.AgentUpdateRollout
	RingName string `json:"ring_name"`
	// RollbackTo is the version a Roll back would restore, for the newest
	// update while it has one.
	RollbackTo *string `json:"rollback_to,omitempty"`
}

type agentUpdateActive struct {
	agentUpdateRow
	Assessment *agentupdate.Assessment `json:"assessment,omitempty"`
}

type agentReleaseSummary struct {
	Version   string   `json:"version"`
	Platforms []string `json:"platforms"`
}

type agentRingSummary struct {
	Ring    int16  `json:"ring"`
	Name    string `json:"name"`
	Devices int    `json:"devices"`
	// Target is the agent version this ring is offered, "" when no update
	// has reached it.
	Target   string                    `json:"target"`
	Versions []store.AgentVersionCount `json:"versions"`
}

type agentUpdateStatusResponse struct {
	// Configured is whether an update can be started here: the server has
	// agent releases and a key to sign offers with.
	Configured bool                  `json:"configured"`
	Releases   []agentReleaseSummary `json:"releases"`
	// GeneralVersion is the version the general ring is offered, or the one
	// most of the fleet runs when no update has reached it.
	GeneralVersion string                        `json:"general_version"`
	Active         *agentUpdateActive            `json:"active,omitempty"`
	Recent         []agentUpdateRow              `json:"recent"`
	Rings          []agentRingSummary            `json:"rings"`
	States         []store.AgentUpdateStateCount `json:"states"`
	// NotSeenDevices is how many devices the rings leave out because they
	// have not checked in for 60 days; they rejoin when they report again.
	NotSeenDevices int `json:"not_seen_devices"`
}

func (s *Server) handleAgentUpdateStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()
	out := agentUpdateStatusResponse{Releases: []agentReleaseSummary{}, Recent: []agentUpdateRow{},
		States: []store.AgentUpdateStateCount{}}

	if s.agentUpdates != nil {
		out.Configured = s.agentUpdates.Configured()
		rels, err := s.agentUpdates.Catalog().Releases()
		if err != nil {
			// The page is still worth showing without the release list.
			s.log.Warn("could not read agent releases", "err", err)
		}
		for _, rel := range rels {
			sum := agentReleaseSummary{Version: rel.Version, Platforms: make([]string, 0, len(rel.Files))}
			for name := range rel.Files {
				sum.Platforms = append(sum.Platforms, name)
			}
			out.Releases = append(out.Releases, sum)
		}
	}

	counts, err := s.db.RingCounts(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	versions, err := s.db.AgentVersionsByRing(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out.NotSeenDevices, err = s.db.NotSeenDevices(ctx, tenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, c := range counts {
		ring := agentRingSummary{Ring: c.Ring, Name: rollout.RingName(c.Ring), Devices: c.Devices,
			Versions: []store.AgentVersionCount{}}
		for _, v := range versions {
			if v.Ring == c.Ring {
				ring.Versions = append(ring.Versions, v)
			}
		}
		target, err := s.db.AgentUpdateTargetForRing(ctx, tenantID, c.Ring)
		switch {
		case err == nil:
			ring.Target = target.Version
		case !errors.Is(err, store.ErrNoAgentUpdate):
			s.fail(w, r, err)
			return
		}
		out.Rings = append(out.Rings, ring)
	}
	if n := len(out.Rings); n > 0 && out.Rings[n-1].Target != "" {
		out.GeneralVersion = out.Rings[n-1].Target
	} else if v, err := s.db.FleetAgentVersion(ctx, tenantID); err == nil {
		out.GeneralVersion = v
	}

	recent, err := s.db.ListAgentUpdates(ctx, tenantID, 20)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i, u := range recent {
		row := agentUpdateRow{AgentUpdateRollout: u, RingName: rollout.RingName(u.Ring)}
		if i == 0 && !u.Rollback && u.PreviousVersion != nil &&
			(u.Status == "rolling" || u.Status == "halted" || u.Status == "complete") {
			row.RollbackTo = u.PreviousVersion
		}
		out.Recent = append(out.Recent, row)
		if u.Status == "rolling" && out.Active == nil {
			active := &agentUpdateActive{agentUpdateRow: row}
			if s.agentUpdates != nil {
				if a, err := s.agentUpdates.Assess(ctx, u); err == nil {
					active.Assessment = &a
				} else {
					s.log.Warn("could not assess an agent update", "err", err, "update_id", u.ID)
				}
			}
			out.Active = active
		}
	}

	if states, err := s.db.AgentUpdateStates(ctx, tenantID); err == nil {
		out.States = states
	} else {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func principalUser(p tenancy.Principal) *uuid.UUID {
	if p.UserID == uuid.Nil {
		return nil
	}
	id := p.UserID
	return &id
}

// agentUpdateError maps the service's refusals onto HTTP.
func (s *Server) agentUpdateError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, agentupdate.ErrNotConfigured):
		writeError(w, r, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, agentupdate.ErrUnknownRelease):
		writeError(w, r, http.StatusNotFound, "this server has no agent release with that version")
	case errors.Is(err, store.ErrNoAgentUpdate):
		writeError(w, r, http.StatusNotFound, "no such agent update is in progress")
	case errors.Is(err, store.ErrAgentUpdateHeld):
		writeError(w, r, http.StatusConflict, "agent updates are held at the pilot ring; switch Security controls back to Automatic to widen this update")
	case errors.Is(err, store.ErrStaleAgentUpdate):
		writeError(w, r, http.StatusConflict, "the agent update moved on while this was being assessed; check its ring and promote again")
	case errors.Is(err, agentupdate.ErrBadSpeed):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, agentupdate.ErrDowngrade), errors.Is(err, agentupdate.ErrAlreadyEverywhere),
		errors.Is(err, agentupdate.ErrNothingToRollBack), errors.Is(err, agentupdate.ErrNewerExists),
		errors.Is(err, agentupdate.ErrUnhealthy), errors.Is(err, agentupdate.ErrFrozen):
		writeError(w, r, http.StatusConflict, strings.TrimPrefix(err.Error(), "agentupdate: "))
	default:
		s.fail(w, r, err)
	}
}

func decodeOptional(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(v); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

func (s *Server) handleStartAgentUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.agentUpdates == nil {
		writeError(w, r, http.StatusServiceUnavailable, agentupdate.ErrNotConfigured.Error())
		return
	}
	var req struct {
		Version string `json:"version"`
		Speed   string `json:"speed"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	if req.Version == "" {
		writeError(w, r, http.StatusBadRequest, "version is required")
		return
	}
	u, err := s.agentUpdates.Start(r.Context(), p.TenantID, req.Version, req.Speed, principalUser(p))
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	s.auditOn(r, p, "agent_update.start", "agent_update", u.ID.String(), map[string]any{
		"version": u.Version, "previous_version": u.PreviousVersion, "speed": u.Speed,
	})
	writeJSON(w, r, http.StatusCreated, agentUpdateRow{AgentUpdateRollout: u, RingName: rollout.RingName(u.Ring)})
}

func (s *Server) handlePromoteAgentUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.agentUpdates == nil {
		writeError(w, r, http.StatusServiceUnavailable, agentupdate.ErrNotConfigured.Error())
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed agent update id")
		return
	}
	var req struct {
		Force bool `json:"force"`
		// Reason is why the person promoted by hand, recorded on the audit
		// row, as a policy rollout's promote records it.
		Reason string `json:"reason"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	reason, ok := promoteReason(w, r, req.Reason)
	if !ok {
		return
	}
	a, ring, err := s.agentUpdates.PromoteByHand(r.Context(), p.TenantID, id, req.Force)
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	detail := map[string]any{
		"from_ring": a.Ring, "to_ring": ring, "forced": req.Force,
		"soaked": a.Soaked, "outside_window": a.OutsideWindow, "awaiting_devices": a.AwaitingDevices,
		"health": a.Health,
	}
	if reason != "" {
		detail["reason"] = reason
	}
	s.auditOn(r, p, "agent_update.promote", "agent_update", id.String(), detail)
	writeJSON(w, r, http.StatusOK, map[string]any{"ring": ring, "ring_name": rollout.RingName(ring)})
}

// handlePromoteAgentUpdateThroughRings widens an update through every
// remaining ring in one action, after its pilot ring has passed, under the
// promote's permission (rollout.manage) and with no force. It stops at the
// first ring a freeze, a closed promotion window or a failed health check
// holds, and answers where and why; 409 when not even the first ring widened.
func (s *Server) handlePromoteAgentUpdateThroughRings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.agentUpdates == nil {
		writeError(w, r, http.StatusServiceUnavailable, agentupdate.ErrNotConfigured.Error())
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed agent update id")
		return
	}
	var req struct {
		// Reason is why the person widened every remaining ring, recorded on
		// the audit row.
		Reason string `json:"reason"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	reason, ok := promoteReason(w, r, req.Reason)
	if !ok {
		return
	}
	walk, u, err := s.agentUpdates.PromoteThroughRings(r.Context(), p.TenantID, id)
	switch {
	case errors.Is(err, rollout.ErrPilotNotPassed), errors.Is(err, rollout.ErrAtLastRing):
		writeError(w, r, http.StatusConflict, err.Error())
		return
	case errors.Is(err, rollout.ErrWalkBlocked):
		writeError(w, r, http.StatusConflict, walk.StopReason)
		return
	case err != nil:
		s.agentUpdateError(w, r, err)
		return
	}
	allDetail := map[string]any{
		"version":     u.Version,
		"from_ring":   walk.FromRing,
		"to_ring":     walk.Ring,
		"steps":       walk.Steps,
		"stopped":     walk.Stopped,
		"stop_reason": walk.StopReason,
	}
	if reason != "" {
		allDetail["reason"] = reason
	}
	s.auditOn(r, p, "agent_update.promote_all", "agent_update", id.String(), allDetail)
	writeJSON(w, r, http.StatusOK, walk)
}

func (s *Server) handleHaltAgentUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed agent update id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "halted by " + p.Email
	}
	if err := s.db.HaltAgentUpdate(r.Context(), p.TenantID, id, reason); err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	s.notify.Emit(r.Context(), p.TenantID, notify.RolloutHalted, notify.Payload{
		Title: "Agent update halted",
		Body:  "Halted by " + p.Email + ": " + reason,
		Link:  "/rollout",
	})
	s.auditOn(r, p, "agent_update.halt", "agent_update", id.String(), map[string]any{"reason": reason})
	writeJSON(w, r, http.StatusOK, map[string]any{"status": "halted", "reason": reason})
}

func (s *Server) handleRollbackAgentUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	if s.agentUpdates == nil {
		writeError(w, r, http.StatusServiceUnavailable, agentupdate.ErrNotConfigured.Error())
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed agent update id")
		return
	}
	u, err := s.agentUpdates.Rollback(r.Context(), p.TenantID, id, principalUser(p))
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	s.auditOn(r, p, "agent_update.rollback", "agent_update", id.String(), map[string]any{
		"rolled_back": u.PreviousVersion, "restored": u.Version, "rollback_id": u.ID.String(),
	})
	writeJSON(w, r, http.StatusOK, agentUpdateRow{AgentUpdateRollout: u, RingName: rollout.RingName(u.Ring)})
}

// handleDeviceAgentUpdate is one device's agent version and update state,
// with the version its ring is offered, for the device detail.
func (s *Server) handleDeviceAgentUpdate(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	d, err := s.db.DeviceAgentUpdateOf(r.Context(), tenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	out := struct {
		store.DeviceAgentUpdate
		RingName string `json:"ring_name"`
		Offered  string `json:"offered,omitempty"`
	}{DeviceAgentUpdate: d, RingName: rollout.RingName(d.Ring)}
	if u, err := s.db.AgentUpdateTargetForRing(r.Context(), tenantID, d.Ring); err == nil {
		out.Offered = u.Version
	}
	writeJSON(w, r, http.StatusOK, out)
}
