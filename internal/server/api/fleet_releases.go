package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/release"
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
		for _, ro := range rolls {
			out = append(out, release.FromPolicyRollout(ro, ""))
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
			writeJSON(w, r, http.StatusOK, rel)
			return
		}
	}
	writeError(w, r, http.StatusNotFound, "release not found")
}
