package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/release"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The v2 fleet-releases read model (docs/V2_RELEASE_MODEL_PLAN.md, item 11): one
// list of every change travelling to the fleet, whichever engine moves it. A
// policy bundle rollout, an agent update and a patch deployment each keep
// their own endpoints, rules and permissions; this is the read side that puts
// them side by side. Ids are "<type>:<engine id>", so they never clash.

type fleetReleasesResponse struct {
	Releases []release.Release `json:"releases"`
	// Presets are the rollout speeds every release type shares.
	Presets []fleetPresetView `json:"presets"`
	// Rings are the five fleet rings, pilot to general.
	Rings []string `json:"rings"`
}

type fleetPresetView struct {
	ID string `json:"id"`
	release.PresetInfo
}

func fleetReleaseID(r release.Release) string { return string(r.Type) + ":" + r.ID }

// collectFleetReleases reads every engine's rows as Releases, newest first. A
// source that is not configured, or that fails to read, is left out and
// logged: one engine being unavailable must not hide the others.
func (s *Server) collectFleetReleases(r *http.Request, tenantID uuid.UUID, limit int) []release.Release {
	ctx := r.Context()
	out := []release.Release{}

	if rolls, err := s.db.ListRollouts(ctx, tenantID, limit); err != nil {
		s.log.Warn("releases: could not read policy rollouts", "err", err)
	} else {
		// A group-scoped bundle names its group, so its scope and its ring
		// counts are the group's, not the whole fleet's.
		groupNames := map[uuid.UUID]string{}
		if groups, err := s.db.ListDeviceGroups(ctx, tenantID); err != nil {
			s.log.Warn("releases: could not read device groups", "err", err)
		} else {
			for _, g := range groups {
				groupNames[g.ID] = g.Name
			}
		}
		for _, ro := range rolls {
			scope := ""
			if ro.DeviceGroupID != nil {
				scope = groupNames[*ro.DeviceGroupID]
				if scope == "" {
					scope = "Device group"
				}
			}
			rel := release.FromPolicyRollout(ro, scope)
			if ro.DeviceGroupID != nil {
				rel.GroupID = ro.DeviceGroupID.String()
			}
			out = append(out, rel)
		}
	}
	if ups, err := s.db.ListAgentUpdates(ctx, tenantID, limit); err != nil {
		s.log.Warn("releases: could not read agent updates", "err", err)
	} else {
		for _, u := range ups {
			out = append(out, release.FromAgentUpdate(u))
		}
	}
	if s.patch != nil {
		if deps, err := s.patch.ListDeployments(ctx, tenantID); err != nil {
			s.log.Warn("releases: could not read patch deployments", "err", err)
		} else {
			for _, d := range deps {
				out = append(out, release.FromPatchDeployment(d))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	for i := range out {
		out[i].Actions = out[i].Allowed()
	}
	return out
}

// filterFleetReleases keeps the releases matching the query's type and status
// lists (comma separated), and "active=1" for those still moving.
func filterFleetReleases(in []release.Release, q map[string][]string) []release.Release {
	want := func(key string) map[string]bool {
		m := map[string]bool{}
		for _, v := range q[key] {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					m[p] = true
				}
			}
		}
		return m
	}
	types, statuses := want("type"), want("status")
	activeOnly := len(q["active"]) > 0 && (q["active"][0] == "1" || q["active"][0] == "true")
	out := make([]release.Release, 0, len(in))
	for _, rel := range in {
		if len(types) > 0 && !types[string(rel.Type)] {
			continue
		}
		if len(statuses) > 0 && !statuses[string(rel.Status)] {
			continue
		}
		if activeOnly && !rel.Status.Active() {
			continue
		}
		out = append(out, rel)
	}
	return out
}

func fleetReleasePresets() []fleetPresetView {
	out := make([]fleetPresetView, 0, len(release.Presets))
	for _, p := range release.Presets {
		out = append(out, fleetPresetView{ID: string(p), PresetInfo: p.Info()})
	}
	return out
}

// handleListFleetReleases is GET /api/v1/fleet-releases?type=&status=&active=&limit=.
func (s *Server) handleListFleetReleases(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	rels := filterFleetReleases(s.collectFleetReleases(r, tenantID, limit), r.URL.Query())
	if len(rels) > limit {
		rels = rels[:limit]
	}
	writeJSON(w, r, http.StatusOK, fleetReleasesResponse{
		Releases: rels,
		Presets:  fleetReleasePresets(),
		Rings:    release.RingNames[:],
	})
}

// handleGetRelease is GET /api/v1/fleet-releases/{id} with id "<type>:<engine id>".
func (s *Server) handleGetFleetRelease(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id := r.PathValue("id")
	for _, rel := range s.collectFleetReleases(r, tenantID, 200) {
		if fleetReleaseID(rel) == id {
			rel.ChartData = s.chartDataFor(r.Context(), tenantID, rel)
			writeJSON(w, r, http.StatusOK, rel)
			return
		}
	}
	writeError(w, r, http.StatusNotFound, "release not found")
}

// chartDataFor builds the per-ring timeline chart data for one release. It
// walks the audit log for ring-entry and ring-leave timestamps and then queries
// the engine for the device counts on the release's version.
func (s *Server) chartDataFor(ctx context.Context, tenantID uuid.UUID, rel release.Release) []release.ChartDataPoint {
	if rel.Type != release.TypePolicy && rel.Type != release.TypeAgent && rel.Type != release.TypePatch {
		return nil
	}
	targetType, targetID, ok := release.AuditTarget(rel.Type, rel.ID)
	if !ok {
		return nil
	}
	// Read every audit entry for this release so we can reconstruct when each
	// ring was entered and left. Limit is generous: a release crossing five
	// rings with a few pauses and resumes still stays well below 200.
	rows, err := s.db.ListAuditEntries(ctx, tenantID, store.AuditFilter{
		TargetType: targetType, TargetID: targetID, Ascending: true, Limit: 200,
	})
	if err != nil {
		s.log.Warn("releases: could not read chart audit rows", "err", err)
		return nil
	}

	entered := map[int]*time.Time{}
	left := map[int]*time.Time{}
	var completedAt *time.Time

	// move records a release going from ring from to ring to at at. Rows are
	// read oldest first, so a ring with no earlier entry is the one the
	// release started in. Rings passed on the way (a promote through several
	// rings, or a skipped empty ring) are entered and left at the same moment.
	move := func(from, to int, at time.Time) {
		if entered[from] == nil {
			t := rel.StartedAt
			entered[from] = &t
		}
		if left[from] == nil || at.After(*left[from]) {
			left[from] = &at
		}
		for r := from + 1; r < to; r++ {
			if entered[r] == nil {
				entered[r] = &at
			}
			if left[r] == nil || at.After(*left[r]) {
				left[r] = &at
			}
		}
		if entered[to] == nil {
			entered[to] = &at
		}
	}

	// Promote, skip and complete actions give us ring transitions.
	for _, row := range rows {
		var detail map[string]any
		_ = json.Unmarshal(row.Detail, &detail)
		switch row.Action {
		case "rollout.promote", "agent_update.promote", "deployment.advanced",
			"rollout.promote_all", "agent_update.promote_all":
			toRing, ok := ringFromDetail(detail)
			if !ok {
				continue
			}
			from := toRing - 1
			if f, ok2 := detail["from_ring"].(float64); ok2 {
				from = int(f)
			}
			move(from, toRing, row.OccurredAt)
			// The engine may say exactly when the new ring was entered.
			if ts, ok2 := detail["ring_entered_at"].(string); ok2 {
				if t, err2 := time.Parse(time.RFC3339Nano, ts); err2 == nil {
					entered[toRing] = &t
				}
			}
		case "rollout.ring_skipped", "agent_update.ring_skipped", "deployment.ring_skipped":
			// A ring with no devices in it is passed straight through: it is
			// entered and left at the moment it is skipped.
			f, ok := detail["ring"].(float64)
			if !ok {
				continue
			}
			from := int(f)
			to := from + 1
			if t, ok2 := ringFromDetail(detail); ok2 && t > from {
				to = t
			}
			move(from, to, row.OccurredAt)
		case "rollout.complete", "agent_update.complete", "deployment.completed":
			t := row.OccurredAt
			completedAt = &t
		case "rollout.halt", "agent_update.halt", "agent_update.rollback", "rollout.rollback", "deployment.cancelled":
			if ts, ok2 := detail["ring_entered_at"].(string); ok2 {
				if t, err2 := time.Parse(time.RFC3339Nano, ts); err2 == nil {
					entered[rel.Ring] = &t
				}
			}
			completedAt = &row.OccurredAt
		}
	}

	// Fall back to the release row for ring timestamps when the audit log did
	// not carry them (older engines write shorter details).
	if entered[rel.Ring] == nil {
		t := rel.RingSince
		entered[rel.Ring] = &t
	}
	if rel.FinishedAt != nil && completedAt == nil {
		completedAt = rel.FinishedAt
	}
	if completedAt != nil && left[rel.Ring] == nil {
		left[rel.Ring] = completedAt
	}

	var fps map[int16]int
	if rel.Type == release.TypePolicy {
		if groupID, ok := releaseScopeGroupID(rel); ok {
			var err error
			fps, err = s.db.FalsePositivesByRing(ctx, tenantID, groupID, releasePolicyVersion(rel), rel.StartedAt)
			if err != nil {
				s.log.Warn("releases: could not count false positives", "err", err)
			}
		}
	}
	out := make([]release.ChartDataPoint, 0, len(release.RingNames))
	for i, name := range release.RingNames {
		pt := release.ChartDataPoint{Ring: i, RingName: name, FalsePositives: fps[int16(i)]}
		if t := entered[i]; t != nil && !t.IsZero() {
			s := t.UTC().Format(time.RFC3339)
			pt.EnteredAt = &s
		}
		if t := left[i]; t != nil && !t.IsZero() {
			s := t.UTC().Format(time.RFC3339)
			pt.LeftAt = &s
		}
		// Device counts come from the engine's live ring aggregates, which is
		// the best available snapshot for a ring the release has already passed.
		if rel.Status == release.StatusComplete || rel.Status == release.StatusStopped || i <= rel.Ring {
			c := s.deviceCountsForRing(ctx, tenantID, rel, i)
			pt.Devices = c.devices
			pt.DevicesOnVersion = c.onVersion
			pt.Failed = c.failed
			pt.NotBack = c.notBack
		}
		out = append(out, pt)
	}
	return out
}

func ringFromDetail(detail map[string]any) (int, bool) {
	switch v := detail["to_ring"].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	}
	return 0, false
}

// ringCounts is how a release's devices stand in one ring.
type ringCounts struct {
	devices, onVersion, failed, notBack int
}

// deviceCountsForRing returns the devices in ring and how many of them are on
// the release's version, for chart purposes, plus (agent and patch) how many
// failed and how many have neither taken it nor failed.
func (s *Server) deviceCountsForRing(ctx context.Context, tenantID uuid.UUID, rel release.Release, ring int) ringCounts {
	switch rel.Type {
	case release.TypePolicy:
		groupID, ok := releaseScopeGroupID(rel)
		if !ok {
			return ringCounts{}
		}
		version := releasePolicyVersion(rel)
		if version == 0 {
			return ringCounts{}
		}
		h, err := s.db.HealthForRing(ctx, tenantID, groupID, int16(ring), version, time.Time{})
		if err != nil {
			return ringCounts{}
		}
		return ringCounts{devices: h.Devices, onVersion: h.OnVersion}
	case release.TypeAgent:
		version := rel.Version
		if version == "" {
			return ringCounts{}
		}
		h, err := s.db.AgentRingHealthFor(ctx, tenantID, int16(ring), version, time.Time{}, time.Time{})
		if err != nil {
			return ringCounts{}
		}
		return ringCounts{devices: h.Devices, onVersion: h.OnVersion, failed: h.Failed, notBack: h.Silent}
	case release.TypePatch:
		counts, err := s.db.PatchRingCountsFor(ctx, tenantID, rel.ID)
		if err != nil {
			return ringCounts{}
		}
		c := counts[ring]
		nb := c.Total - c.Installed - c.Failed
		if nb < 0 {
			nb = 0
		}
		return ringCounts{devices: c.Total, onVersion: c.Installed, failed: c.Failed, notBack: nb}
	}
	return ringCounts{}
}

func releasePolicyVersion(rel release.Release) int64 {
	if rel.Version == "" {
		return 0
	}
	v, _ := strconv.ParseInt(rel.Version, 10, 64)
	return v
}

// releaseScopeGroupID is the device group a policy release is scoped to, or
// nil for the tenant-wide bundle.
func releaseScopeGroupID(rel release.Release) (*uuid.UUID, bool) {
	if rel.GroupID == "" {
		return nil, true
	}
	id, err := uuid.Parse(rel.GroupID)
	if err != nil {
		return nil, false
	}
	return &id, true
}

// splitFleetReleaseID reads "<type>:<engine id>".
func splitFleetReleaseID(id string) (release.Type, string, bool) {
	typ, engineID, ok := strings.Cut(id, ":")
	if !ok || engineID == "" || !release.ValidType(release.Type(typ)) {
		return "", "", false
	}
	return release.Type(typ), engineID, true
}

// handleFleetReleaseAction is POST /api/v1/fleet-releases/{id}/{action}, with
// action promote, promote-all, pause, resume, rollback or halt. It hands the request to the
// release's own engine endpoint, so that endpoint's permission, gates,
// two-person rule, reason handling and audit trail all apply exactly as when
// the action is taken on the engine's own page. An action the engine does not
// have answers 409 and names where to do it.
func (s *Server) handleFleetReleaseAction(w http.ResponseWriter, r *http.Request) {
	typ, engineID, ok := splitFleetReleaseID(r.PathValue("id"))
	if !ok {
		writeError(w, r, http.StatusNotFound, "release not found")
		return
	}
	action := release.Action(r.PathValue("action"))
	if !release.ValidAction(action) {
		writeError(w, r, http.StatusBadRequest, "action must be promote, promote-all, pause, resume, rollback or halt")
		return
	}
	verb, ok := release.EngineAction(typ, action)
	if !ok {
		writeError(w, r, http.StatusConflict, "a "+string(typ)+" release cannot be "+string(action)+"d from here; use its own page")
		return
	}
	r.SetPathValue("id", engineID)
	switch typ {
	case release.TypePolicy:
		switch verb {
		case "promote":
			s.handlePromoteRollout(w, r)
		case "promote-all":
			s.handlePromoteRolloutThroughRings(w, r)
		case "halt":
			s.handleHaltRollout(w, r)
		case "pause":
			s.handlePauseRollout(w, r)
		case "resume":
			s.handleResumeRollout(w, r)
		default:
			s.handleRollbackRollout(w, r)
		}
	case release.TypeAgent:
		switch verb {
		case "promote":
			s.handlePromoteAgentUpdate(w, r)
		case "promote-all":
			s.handlePromoteAgentUpdateThroughRings(w, r)
		case "halt":
			s.handleHaltAgentUpdate(w, r)
		case "pause":
			s.handlePauseAgentUpdate(w, r)
		case "resume":
			s.handleResumeAgentUpdate(w, r)
		default:
			s.handleRollbackAgentUpdate(w, r)
		}
	default:
		r.SetPathValue("action", verb)
		s.handlePatchDeploymentAction(w, r)
	}
}

// handleFleetReleaseHistory is GET /api/v1/fleet-releases/{id}/history: what
// was done to the release, oldest first, read back from the audit log where
// every engine records its moves against the release's own object.
func (s *Server) handleFleetReleaseHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.releaseHistoryReader(w, r)
	if !ok {
		return
	}
	typ, engineID, ok := splitFleetReleaseID(r.PathValue("id"))
	if !ok {
		writeError(w, r, http.StatusNotFound, "release not found")
		return
	}
	targetType, targetID, _ := release.AuditTarget(typ, engineID)
	rows, err := s.db.ListAuditEntries(r.Context(), tenantID, store.AuditFilter{
		TargetType: targetType, TargetID: targetID, Ascending: true, Limit: 200,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]release.HistoryEntry, 0, len(rows))
	for _, row := range rows {
		out = append(out, release.FromAudit(row.OccurredAt, row.ActorEmail, row.Action, row.Detail))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"history": out})
}

// releaseHistoryReader admits who may read a release's audit trail: those who
// may read the audit log (an admin or an auditor), and those who run releases
// (rollout.manage or patch.deploy), who see these moves on their own pages.
func (s *Server) releaseHistoryReader(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return uuid.Nil, false
	}
	if p.IsAdmin() || p.Role == "auditor" {
		return p.TenantID, true
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return uuid.Nil, false
	}
	if !set.Has(rbac.RolloutManage) && !set.Has(rbac.PatchDeploy) {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return uuid.Nil, false
	}
	return p.TenantID, true
}
