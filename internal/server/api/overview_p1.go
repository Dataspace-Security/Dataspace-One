package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/dataspace-security/dssone/internal/server/home"
	"github.com/dataspace-security/dssone/internal/server/posture"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The Overview and shell endpoints of build package p1 (gaps G2, G5, GA5 and
// GA7; G1 and G3 extend GET /api/v1/summary in store/summary.go). Every one
// is a read, tenant-scoped by the principal and RLS, and open to every
// console role exactly as the summary and GET /home are -- except the
// pending-requests series, which follows the pending queue's own gate
// (approval.decide).
//
//	GET /api/v1/posture              the posture score, its parts, last week's score
//	GET /api/v1/destinations/top     where the window's events tried to go
//	GET /api/v1/enforcement/by-os    what each operating system can block

// PostureHistoryDays is how many days the posture response's history covers,
// today (live) included: the KPI sparklines' seven points.
const PostureHistoryDays = 7

// PosturePreviousDays is how far back "previous" reads: the stored score of
// seven days ago, "this week" on the gauge.
const PosturePreviousDays = 7

type postureDay struct {
	// Day is the UTC date.
	Day string `json:"day"`
	// Score and the device figures are null on a day with no snapshot.
	Score            *int `json:"score"`
	DevicesProtected *int `json:"devices_protected"`
	DevicesFleet     *int `json:"devices_fleet"`
	// Live marks today, computed now rather than read from a snapshot.
	Live bool `json:"live"`
}

type postureResponse struct {
	posture.Result
	Band    string `json:"band"`
	Formula string `json:"formula"`
	// Previous is the stored score of PreviousOn (seven days ago); both
	// null, with Change, when that day has no snapshot.
	Previous   *int         `json:"previous"`
	PreviousOn *string      `json:"previous_on"`
	Change     *int         `json:"change"`
	History    []postureDay `json:"history"`
	// RequestsPendingSeries is the requests waiting for a decision at each
	// of the history's days (the last one now); null for a role that may not
	// read the pending queue.
	RequestsPendingSeries []int     `json:"requests_pending_series"`
	ComputedAt            time.Time `json:"computed_at"`
}

// utcDay is the UTC date a snapshot is filed under, as compliance's is.
func utcDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// patchPostureState reads the patch part's facts: whether the tenant holds
// Patcher, and its compliance figure (the one GET /patch/compliance serves).
func (s *Server) patchPostureState(ctx context.Context, tenantID uuid.UUID) (state string, compliant, total int) {
	if s.patch == nil {
		return posture.PatchNotInPlan, 0, 0
	}
	holds := false
	for _, v := range s.visibleProducts(ctx, tenantID) {
		if v.Product == billing.ProductPatcher {
			holds = true
		}
	}
	if !holds {
		return posture.PatchNotInPlan, 0, 0
	}
	c, err := s.patch.Compliance(ctx, tenantID, "")
	if err != nil {
		s.postureLog().Warn("posture: patch compliance could not be read", "tenant", tenantID, "err", err)
		return posture.PatchNotAvailable, 0, 0
	}
	switch {
	case c.Total == 0:
		return posture.PatchNoDevices, 0, 0
	case c.ApprovedPackages == 0:
		return posture.PatchNoCatalogue, 0, 0
	}
	return posture.PatchMeasured, c.Compliant, c.Total
}

// livePosture computes the score now, with the facts it came from.
func (s *Server) livePosture(ctx context.Context, tenantID uuid.UUID, now time.Time) (posture.Result, home.Counts, string, error) {
	h, err := s.computeHome(ctx, tenantID, now)
	if err != nil {
		return posture.Result{}, home.Counts{}, "", err
	}
	counts, err := s.db.PostureInputs(ctx, tenantID, now)
	if err != nil {
		return posture.Result{}, home.Counts{}, "", err
	}
	state, compliant, total := s.patchPostureState(ctx, tenantID)
	// The fleet is live plus offline, uninstalled devices left out: the
	// console's fleetFigures, so the part and the Overview card agree.
	res := posture.Compute(posture.Input{
		DevicesProtected:  h.Counts.Protected,
		DevicesFleet:      h.Counts.Live + h.Counts.Offline,
		PoliciesEnforcing: counts.PoliciesEnforcing,
		PoliciesEnabled:   counts.PoliciesEnabled,
		DevicesLive:       h.Counts.Live,
		DevicesInEnforce:  h.Counts.InEnforceMode,
		IncidentsOpen:     counts.IncidentsOpen,
		IncidentsLate:     counts.IncidentsLate,
		PatchState:        state,
		PatchCompliant:    compliant,
		PatchTotal:        total,
	})
	return res, h.Counts, state, nil
}

func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()
	now := time.Now()

	res, counts, _, err := s.livePosture(ctx, p.TenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	today := utcDay(now)
	from := today.AddDate(0, 0, -PosturePreviousDays)
	if hist := today.AddDate(0, 0, -(PostureHistoryDays - 1)); hist.Before(from) {
		from = hist
	}
	snaps, err := s.db.PostureSnapshotsSince(ctx, p.TenantID, from)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	byDay := map[string]store.PostureSnapshot{}
	for _, sn := range snaps {
		byDay[sn.TakenOn.Format(time.DateOnly)] = sn
	}

	out := postureResponse{
		Result:     res,
		Band:       posture.Band(res.Score),
		Formula:    posture.Formula,
		ComputedAt: now.UTC(),
	}
	prevDay := today.AddDate(0, 0, -PosturePreviousDays).Format(time.DateOnly)
	if sn, ok := byDay[prevDay]; ok {
		prev := sn.Score
		change := res.Score - prev
		out.Previous, out.PreviousOn, out.Change = &prev, &prevDay, &change
	}
	for i := PostureHistoryDays - 1; i >= 0; i-- {
		d := today.AddDate(0, 0, -i)
		key := d.Format(time.DateOnly)
		day := postureDay{Day: key}
		if i == 0 {
			score, prot, fleet := res.Score, counts.Protected, counts.Live+counts.Offline
			day.Score, day.DevicesProtected, day.DevicesFleet, day.Live = &score, &prot, &fleet, true
		} else if sn, ok := byDay[key]; ok {
			score, prot, fleet := sn.Score, sn.DevicesProtected, sn.DevicesFleet
			day.Score, day.DevicesProtected, day.DevicesFleet = &score, &prot, &fleet
		}
		out.History = append(out.History, day)
	}

	// The pending queue is approval.decide's (handleListApprovals); its
	// history is too.
	if set, _, err := s.effectivePermissions(ctx, p); err == nil && set.Has(rbac.ApprovalDecide) {
		series, err := s.db.PendingRequestsSeries(ctx, p.TenantID, now, PostureHistoryDays)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out.RequestsPendingSeries = series
	}
	writeJSON(w, r, http.StatusOK, out)
}

// TakePostureSnapshot records today's posture for one tenant, reporting
// whether a new row was written. A day whose patch figure could not be read
// is not recorded: a score that dropped for a read error would be "down 25
// points" a week later.
func (s *Server) TakePostureSnapshot(ctx context.Context, tenantID uuid.UUID, now time.Time) (bool, error) {
	res, counts, patchState, err := s.livePosture(ctx, tenantID, now)
	if err != nil {
		return false, err
	}
	if patchState == posture.PatchNotAvailable {
		return false, errors.New("patch compliance unavailable; snapshot skipped")
	}
	factors, err := json.Marshal(res.Factors)
	if err != nil {
		return false, err
	}
	return s.db.PutPostureSnapshot(ctx, store.PostureSnapshot{
		TenantID: tenantID, TakenOn: utcDay(now), Score: res.Score, Factors: factors,
		DevicesProtected: counts.Protected, DevicesFleet: counts.Live + counts.Offline,
	})
}

// PostureSnapshotInterval is how often the worker looks for tenants without
// today's snapshot: hourly, so a server restarted mid-day still records the
// day, and the unique key makes the extra passes free.
const PostureSnapshotInterval = time.Hour

// RunPostureSnapshots records each tenant's posture once a UTC day, at
// start-up and then hourly, until ctx ends. Safe on every replica: the
// unique (tenant, day) key refuses a second write. The writes are the
// system's own bookkeeping, not a person's action, so like the compliance
// snapshot worker they are not audited.
func (s *Server) RunPostureSnapshots(ctx context.Context) {
	s.PosturePass(ctx, time.Now())
	t := time.NewTicker(PostureSnapshotInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.PosturePass(ctx, time.Now())
		}
	}
}

// PosturePass is one pass of RunPostureSnapshots.
func (s *Server) PosturePass(ctx context.Context, now time.Time) {
	tenants, err := s.db.TenantsNeedingPostureSnapshot(ctx, utcDay(now))
	if err != nil {
		s.postureLog().Warn("could not list tenants needing a posture snapshot", "err", err)
		return
	}
	for _, id := range tenants {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.TakePostureSnapshot(ctx, id, now); err != nil {
			s.postureLog().Warn("posture snapshot failed", "tenant", id, "err", err)
		}
	}
}

func (s *Server) postureLog() *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.Default()
}

// handleTopDestinations is G5: the window's events grouped by destination.
func (s *Server) handleTopDestinations(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rng := store.SummaryRangeWeek
	if raw := r.URL.Query().Get("range"); raw != "" {
		var ok bool
		if rng, ok = store.ParseSummaryRange(raw); !ok {
			writeError(w, r, http.StatusBadRequest, "range must be one of 24h, 7d, 30d")
			return
		}
	}
	limit := 5
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 50 {
			writeError(w, r, http.StatusBadRequest, "limit must be 1 to 50")
			return
		}
		limit = n
	}
	now := time.Now()
	rows, total, err := s.db.TopDestinations(r.Context(), tenantID, now.Add(-rng.Window()), now, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"range": rng, "destinations": rows, "total": total,
	})
}

type osCapability struct {
	// OS is the agent's runtime name: windows, darwin, linux.
	OS      string `json:"os"`
	Devices int    `json:"devices"`
	// CanBlock is devices that can stop an operation: an attached blocking
	// hook reported, or an OS that blocks without one (Linux, fanotify).
	CanBlock int `json:"can_block"`
	// RecordsOnly is the rest: they record what a policy would do.
	RecordsOnly int `json:"records_only"`
	InEnforce   int `json:"in_enforce"`
	Monitoring  int `json:"monitoring"`
	// Reason says why devices on this OS only record; empty when all can block.
	Reason string `json:"reason,omitempty"`
}

// handleEnforcementByOS is GA7: the fleet's blocking capability per OS.
func (s *Server) handleEnforcementByOS(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.EnforcementByOS(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]osCapability, 0, len(rows))
	for _, row := range rows {
		c := osCapability{OS: row.OS, Devices: row.Devices,
			InEnforce: row.InEnforce, Monitoring: row.Monitoring}
		if ok, reason := coverage.CanBlockOn(row.OS); ok {
			c.CanBlock = row.Devices
		} else {
			c.CanBlock = row.ShimOK
			if c.CanBlock < row.Devices {
				c.Reason = reason
			}
		}
		c.RecordsOnly = row.Devices - c.CanBlock
		out = append(out, c)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"by_os": out})
}

// peopleRiskRoles are the roles that read incidents (handleListIncidents is
// open to every console role): owner, admin, analyst and auditor. Anything
// else -- a role added later for employees, say -- is refused.
var peopleRiskRoles = map[string]bool{"owner": true, "admin": true, "analyst": true, "auditor": true}

// PeopleRiskFormula is the score's one-sentence explanation; the console
// shows it as the card's tooltip. Keep it in step with store.PeopleRisk.
const PeopleRiskFormula = "Each person's score is the sum of the risk scores (0–100) of their incidents first seen in this period, leaving out incidents resolved as a false positive."

type personRiskRow struct {
	// UserRef is what the caller may see: a pseudonym while the workspace
	// pseudonymises users and the caller cannot identify people, the
	// recorded reference otherwise. Display is the same value.
	UserRef          string `json:"user_ref"`
	Display          string `json:"display"`
	UserPseudonymous bool   `json:"user_pseudonymous,omitempty"`
	// Dept is omitted: the product records no department for a user.
	Dept      string `json:"dept,omitempty"`
	Score     int    `json:"score"`
	Events    int    `json:"events"`
	Incidents int    `json:"incidents"`
	// RepeatOffender: over the workspace's repeat-offender threshold (PRD
	// 4/5). An indicator for review (Rule 23).
	RepeatOffender bool `json:"repeat_offender,omitempty"`
}

// handlePeopleRisk is G4, "People with the most risk" on the Overview
// (approved by the product owner 2026-11-28 as the one exception to the
// no-employee-ranking rule): the top people by the score above, from
// incidents and events only, under the caller's pseudonym view. The ranking
// never reveals a pseudonym, not even for a person whose case was opened:
// every row goes through the view with revealed=false.
func (s *Server) handlePeopleRisk(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !peopleRiskRoles[p.Role] {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	rng := store.SummaryRangeWeek
	if raw := r.URL.Query().Get("range"); raw != "" {
		var ok bool
		if rng, ok = store.ParseSummaryRange(raw); !ok {
			writeError(w, r, http.StatusBadRequest, "range must be one of 24h, 7d, 30d")
			return
		}
	}
	limit := 5
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 50 {
			writeError(w, r, http.StatusBadRequest, "limit must be 1 to 50")
			return
		}
		limit = n
	}
	now := time.Now()
	ranked, err := s.db.PeopleRisk(r.Context(), p.TenantID, now.Add(-rng.Window()), now, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refs := make([]string, 0, len(ranked))
	for _, pr := range ranked {
		refs = append(refs, pr.UserRef)
	}
	irs, err := s.db.GetInsiderRiskSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	repeat, err := s.db.RepeatOffenderSet(r.Context(), p.TenantID, refs, now.AddDate(0, 0, -irs.RepeatWindowDays), irs.RepeatThreshold)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	rows := make([]personRiskRow, 0, len(ranked))
	for _, pr := range ranked {
		ref, pseudo := view.User(pr.UserRef, false)
		rows = append(rows, personRiskRow{UserRef: ref, Display: ref, UserPseudonymous: pseudo,
			Score: pr.Score, Events: pr.Events, Incidents: pr.Incidents, RepeatOffender: repeat[pr.UserRef] > 0})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"range": rng, "people": rows, "pseudonymous": view.Pseudonymous(), "formula": PeopleRiskFormula,
	})
}
