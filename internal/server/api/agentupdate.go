package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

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
	// Channel is the release's channel; Startable is false for a beta
	// release while the workspace is on stable (PRD 31).
	Channel   string `json:"channel"`
	Startable bool   `json:"startable"`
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
	Configured bool `json:"configured"`
	// Channel is the workspace's release channel, stable or beta.
	Channel  string                `json:"channel"`
	Releases []agentReleaseSummary `json:"releases"`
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
	// Auto is the workspace's "Automatic agent updates" setting (0634), and
	// AutoNext what it will do next: the release it starts and when, or why
	// it is waiting.
	Auto     store.AgentAutoUpdate `json:"auto"`
	AutoNext *agentAutoNext        `json:"auto_next,omitempty"`
}

// agentAutoNext is the automatic updater's next step for the workspace.
type agentAutoNext struct {
	// Version is the newest release the workspace may start.
	Version string `json:"version"`
	// Starts is true when the next pass (within AutoInterval) starts it.
	Starts bool `json:"starts"`
	// Reason is why it does not, when it does not.
	Reason string `json:"reason,omitempty"`
	// IntervalSeconds is how often the updater looks.
	IntervalSeconds int `json:"interval_seconds"`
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
		channel, cerr := s.db.ReleaseChannel(ctx, tenantID)
		if cerr != nil {
			channel = agentupdate.ChannelStable
		}
		out.Channel = channel
		for _, rel := range rels {
			sum := agentReleaseSummary{Version: rel.Version, Platforms: make([]string, 0, len(rel.Files)),
				Channel: rel.Channel, Startable: rel.Channel != agentupdate.ChannelBeta || channel == agentupdate.ChannelBeta}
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
			(u.Status == "rolling" || u.Status == "paused" || u.Status == "halted" || u.Status == "complete") {
			row.RollbackTo = u.PreviousVersion
		}
		out.Recent = append(out.Recent, row)
		// A paused update (by a person or by a failed health check) is still
		// in progress: it is shown with its controls so it can be resumed.
		if (u.Status == "rolling" || u.Status == "paused") && out.Active == nil {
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
		// append keeps the empty list when there are no rows: a nil slice
		// encodes as null, which the console cannot filter.
		out.States = append(out.States, states...)
	} else {
		s.fail(w, r, err)
		return
	}
	if out.Auto, err = s.db.GetAgentAutoUpdate(ctx, tenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	out.AutoNext = s.agentAutoNext(ctx, tenantID, out.Auto.Enabled, out.GeneralVersion)
	writeJSON(w, r, http.StatusOK, out)
}

// agentAutoNext says what automatic updates will do next, for the console.
// Nil when the server has no release to offer.
func (s *Server) agentAutoNext(ctx context.Context, tenantID uuid.UUID, enabled bool, general string) *agentAutoNext {
	if s.agentUpdates == nil {
		return nil
	}
	rel, ok, err := s.agentUpdates.LatestRelease(ctx, tenantID)
	if err != nil || !ok {
		return nil
	}
	hist, err := s.db.AgentVersionHistoryOf(ctx, tenantID, rel.Version)
	if err != nil {
		return nil
	}
	in := agentupdate.AutoInput{Workspace: enabled, Latest: rel.Version, General: general, History: hist, WindowOK: true}
	if wnd, err := s.db.GetRolloutWindow(ctx, tenantID); err == nil {
		in.WindowOK, in.WindowWhy, _ = wnd.Allows(time.Now())
	}
	starts, reason := agentupdate.AutoStartDecision(in)
	return &agentAutoNext{Version: rel.Version, Starts: starts, Reason: reason,
		IntervalSeconds: int(agentupdate.AutoInterval / time.Second)}
}

// handleSetAgentAutoUpdate: PUT /api/v1/agent-update/auto {enabled}. The
// same permission as starting an update by hand, and audited.
func (s *Server) handleSetAgentAutoUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "enabled is required")
		return
	}
	before, err := s.db.SetAgentAutoUpdate(r.Context(), p.TenantID, *req.Enabled, p.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "agent_update.auto_set", "tenant", p.TenantID.String(), map[string]any{
		"from": before, "to": *req.Enabled,
	})
	setting, err := s.db.GetAgentAutoUpdate(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, setting)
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
	case errors.Is(err, store.ErrAgentUpdatePaused):
		writeError(w, r, http.StatusConflict, "the agent update is already paused")
	case errors.Is(err, store.ErrAgentUpdateNotPaused):
		writeError(w, r, http.StatusConflict, "the agent update is not paused")
	case errors.Is(err, store.ErrStaleAgentUpdate):
		writeError(w, r, http.StatusConflict, "the agent update moved on while this was being assessed; check its ring and promote again")
	case errors.Is(err, agentupdate.ErrBadSpeed):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, agentupdate.ErrDowngrade), errors.Is(err, agentupdate.ErrAlreadyEverywhere),
		errors.Is(err, agentupdate.ErrNothingToRollBack), errors.Is(err, agentupdate.ErrNewerExists),
		errors.Is(err, agentupdate.ErrUnhealthy), errors.Is(err, agentupdate.ErrFrozen),
		errors.Is(err, agentupdate.ErrBetaOnStable):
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

func init() {
	// An approved agent update start replays the start handler (p8_approvals.go).
	replayRoutes["agentupdate.start"] = replayRoute{http.MethodPost, "/api/v1/agent-update",
		func(s *Server) http.HandlerFunc { return s.handleStartAgentUpdate }}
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
	// A second person: always for an emergency start, which skips the soak
	// and the impact gate; for any start when the workspace has put agent
	// updates behind two people (v2 release model, plan item 10). The stored
	// request replays this handler as the approver, so every check below runs
	// again against the state at that moment.
	if body, err := json.Marshal(req); err == nil {
		if s.p8GateReplayForced(w, r, p, store.ChangeActionAgentUpdateStart, replayParams{
			Route: "agentupdate.start", Summary: "start agent " + req.Version,
		}, body, req.Speed == rollout.SpeedEmergency) {
			return
		}
	}
	// Prepare (the release check and the signed sequence number) runs on its
	// own connections, so the row and the audit line that records it can both
	// land in one tenant transaction: a start that fails to commit leaves
	// neither.
	u, err := s.agentUpdates.PrepareStart(r.Context(), p.TenantID, req.Version, req.Speed, principalUser(p))
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		created, err := s.agentUpdates.StartTx(ctx, tx, u)
		if err != nil {
			return err
		}
		u = created
		return s.auditInTx(ctx, tx, p, "agent_update.start", "agent_update", u.ID.String(), map[string]any{
			"version": u.Version, "previous_version": u.PreviousVersion, "speed": u.Speed,
		})
	})
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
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
	// The ring's judgement and the advance run under one tenant transaction,
	// with the audit line that records the act: a promote that fails to commit
	// leaves no widened ring and no record, and vice versa.
	var a agentupdate.Assessment
	var ring int16
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, ring, err = s.agentUpdates.PromoteByHandTx(ctx, tx, p.TenantID, id, req.Force)
		if err != nil {
			return err
		}
		detail := map[string]any{
			"from_ring": a.Ring, "to_ring": ring, "forced": req.Force,
			"soaked": a.Soaked, "outside_window": a.OutsideWindow, "awaiting_devices": a.AwaitingDevices,
			"health": a.Health,
		}
		if reason != "" {
			detail["reason"] = reason
		}
		return s.auditInTx(ctx, tx, p, "agent_update.promote", "agent_update", id.String(), detail)
	})
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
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
	var walk rollout.Walk
	var u store.AgentUpdateRollout
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		walk, u, err = s.agentUpdates.PromoteThroughRingsTx(ctx, tx, p.TenantID, id)
		if err != nil {
			return err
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
		return s.auditInTx(ctx, tx, p, "agent_update.promote_all", "agent_update", id.String(), allDetail)
	})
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
	// The halt and its audit line commit in one tenant transaction; the alert
	// follows, as before, only when the halt has landed.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.agentUpdates.HaltTx(ctx, tx, p.TenantID, id, reason); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "agent_update.halt", "agent_update", id.String(), map[string]any{"reason": reason})
	}); err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	s.notify.Emit(r.Context(), p.TenantID, notify.RolloutHalted, notify.Payload{
		Title: "Agent update halted",
		Body:  "Halted by " + p.Email + ": " + reason,
		Link:  "/rollout",
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"status": "halted", "reason": reason})
}

// handlePauseAgentUpdate and handleResumeAgentUpdate are the temporary stop
// (0642), the same one a policy rollout has: the update stops widening, the
// rings it reached keep its version, and its soak does not count the pause.
// Same permission as halt; each is audited in the same transaction.
func (s *Server) handlePauseAgentUpdate(w http.ResponseWriter, r *http.Request) {
	s.pauseOrResumeAgentUpdate(w, r, true)
}

func (s *Server) handleResumeAgentUpdate(w http.ResponseWriter, r *http.Request) {
	s.pauseOrResumeAgentUpdate(w, r, false)
}

func (s *Server) pauseOrResumeAgentUpdate(w http.ResponseWriter, r *http.Request, pause bool) {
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
		Reason string `json:"reason"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	action, status := "agent_update.resume", "rolling"
	if pause {
		action, status = "agent_update.pause", "paused"
		if reason == "" {
			reason = "paused by " + p.Email
		}
	}
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if pause {
			err = s.agentUpdates.PauseTx(ctx, tx, id, reason)
		} else {
			err = s.agentUpdates.ResumeTx(ctx, tx, id)
		}
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, action, "agent_update", id.String(), map[string]any{"reason": reason})
	}); err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"status": status, "reason": reason})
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
	// The signed rollback row is prepared on its own connections; it then lands
	// with the close of the original update and the audit line in one tenant
	// transaction, so a rollback that fails to commit offers nothing.
	orig, row, err := s.agentUpdates.PrepareRollback(r.Context(), p.TenantID, id, principalUser(p))
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	var created store.AgentUpdateRollout
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = s.agentUpdates.RollbackTx(ctx, tx, orig, row)
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "agent_update.rollback", "agent_update", id.String(), map[string]any{
			"rolled_back": created.PreviousVersion, "restored": created.Version, "rollback_id": created.ID.String(),
		})
	})
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, agentUpdateRow{AgentUpdateRollout: created, RingName: rollout.RingName(created.Ring)})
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
		// Latest is the newest release the workspace may start, and
		// AutoUpdate the workspace's setting: with Active, what the
		// console says this device gets next, and when.
		Latest     string                   `json:"latest,omitempty"`
		AutoUpdate bool                     `json:"auto_update"`
		Active     *deviceAgentUpdateActive `json:"active,omitempty"`
	}{DeviceAgentUpdate: d, RingName: rollout.RingName(d.Ring)}
	if u, err := s.db.AgentUpdateTargetForRing(r.Context(), tenantID, d.Ring); err == nil {
		out.Offered = u.Version
	}
	if auto, err := s.db.GetAgentAutoUpdate(r.Context(), tenantID); err == nil {
		out.AutoUpdate = auto.Enabled
	}
	if s.agentUpdates != nil {
		if rel, ok, err := s.agentUpdates.LatestRelease(r.Context(), tenantID); err == nil && ok {
			out.Latest = rel.Version
		}
	}
	if recent, err := s.db.ListAgentUpdates(r.Context(), tenantID, 1); err == nil && len(recent) == 1 &&
		(recent[0].Status == "rolling" || recent[0].Status == "paused") {
		u := recent[0]
		a := &deviceAgentUpdateActive{Version: u.Version, Ring: u.Ring, RingName: rollout.RingName(u.Ring),
			RingEnteredAt: u.RingEnteredAt, AutoPromote: u.AutoPromote}
		if u.SoakSeconds != nil {
			a.SoakSeconds = *u.SoakSeconds
		}
		out.Active = a
	}
	writeJSON(w, r, http.StatusOK, out)
}

// deviceAgentUpdateActive is the update rolling now, as the device page
// needs it to say when the device's ring is reached.
type deviceAgentUpdateActive struct {
	Version       string    `json:"version"`
	Ring          int16     `json:"ring"`
	RingName      string    `json:"ring_name"`
	RingEnteredAt time.Time `json:"ring_entered_at"`
	SoakSeconds   int       `json:"soak_seconds"`
	AutoPromote   bool      `json:"auto_promote"`
}

// handleDeviceAgentUpdateNow: POST /api/v1/devices/{id}/agent-update
// {version?}. "Update now" on the device page: offers this one device the
// version (the newest release when none is named) on its next check-in,
// whatever its ring and its own mode. Signed like any offer; installed the
// way the agent was installed (binary swap, or its .deb/.rpm/.msi/.pkg).
func (s *Server) handleDeviceAgentUpdateNow(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	o, err := s.agentUpdates.PrepareDeviceOffer(r.Context(), p.TenantID, id, strings.TrimSpace(req.Version), principalUser(p))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, agentupdate.ErrDeviceNewer) {
		writeError(w, r, http.StatusConflict, strings.TrimPrefix(err.Error(), "agentupdate: "))
		return
	}
	if err != nil {
		s.agentUpdateError(w, r, err)
		return
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.PutDeviceAgentUpdateOfferTx(ctx, tx, o); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "agent_update.device_now", "device", id.String(), map[string]any{
			"version": o.Version, "seq": o.Seq,
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, o)
}

// handleSetDeviceAgentUpdateMode: PUT /api/v1/devices/{id}/agent-update/mode
// {mode}: follow the workspace, always automatic, or hold at its version.
func (s *Server) handleSetDeviceAgentUpdateMode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if !decodeOptional(w, r, &req) {
		return
	}
	if !store.ValidDeviceUpdateMode(req.Mode) {
		writeError(w, r, http.StatusBadRequest, "mode must be follow, auto or hold")
		return
	}
	before, err := s.db.SetDeviceAgentUpdateMode(r.Context(), p.TenantID, id, req.Mode)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "agent_update.device_mode", "device", id.String(), map[string]any{
		"from": before, "to": req.Mode,
	})
	writeJSON(w, r, http.StatusOK, map[string]string{"mode": req.Mode})
}
