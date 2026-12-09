package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/insider"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Insider-risk indicators (PRD 4 and 5): repeat offenders, cross-channel
// chains, anomaly detections against each person's own baseline, and
// per-person and per-file timelines.
//
// Rule 23. Every answer here is an indicator for a person to review. None of
// these endpoints changes what the product does to anyone: there is no
// "block this person" or "flag for HR" here, and the anomaly queue's only
// write is a reviewer recording that they looked. Risk reaches enforcement
// only through a policy condition an administrator wrote. Every response
// carries RuleNotice so whatever shows it can say so.

// RuleNotice is the sentence every insider-risk view shows.
const RuleNotice = "These are indicators for a person to review, not findings. Nothing here blocks, " +
	"disciplines or reports anyone on its own; risk changes what the product does only through " +
	"a policy condition an administrator wrote."

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) insiderRiskRoutes() {
	s.mux.Handle("GET /api/v1/insider-risk/settings", s.authenticated(s.handleGetInsiderSettings))
	s.mux.Handle("PUT /api/v1/insider-risk/settings", s.authenticated(s.handlePutInsiderSettings))
	s.mux.Handle("GET /api/v1/insider-risk/repeat-offenders", s.authenticated(s.handleRepeatOffenders))
	s.mux.Handle("GET /api/v1/insider-risk/anomalies", s.authenticated(s.handleListAnomalies))
	s.mux.Handle("POST /api/v1/insider-risk/anomalies/detect", s.authenticated(s.handleDetectAnomalies))
	s.mux.Handle("POST /api/v1/insider-risk/anomalies/{id}/review", s.authenticated(s.handleReviewAnomaly))
	s.mux.Handle("GET /api/v1/incidents/{id}/chain", s.authenticated(s.handleIncidentChain))
	s.mux.Handle("GET /api/v1/timeline/person", s.authenticated(s.handlePersonTimeline))
	s.mux.Handle("GET /api/v1/timeline/file", s.authenticated(s.handleFileTimeline))
}

// insiderReader admits the roles that read people's risk (G4's list).
func (s *Server) insiderReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return p, false
	}
	if !peopleRiskRoles[p.Role] {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return p, false
	}
	return p, true
}

func (s *Server) handleGetInsiderSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	st, err := s.db.GetInsiderRiskSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"settings": st, "detectors": risk.Detectors, "notice": RuleNotice})
}

func (s *Server) handlePutInsiderSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var body store.InsiderRiskSettings
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	switch {
	case body.RepeatWindowDays < 1 || body.RepeatWindowDays > 365:
		writeError(w, r, http.StatusBadRequest, "the repeat window is 1 to 365 days")
		return
	case body.RepeatThreshold < 2 || body.RepeatThreshold > 100:
		writeError(w, r, http.StatusBadRequest, "the repeat threshold is 2 to 100 incidents")
		return
	case body.CorrelationWindowHours < 1 || body.CorrelationWindowHours > 720:
		writeError(w, r, http.StatusBadRequest, "the correlation window is 1 to 720 hours")
		return
	case body.AnomalyMultiplier < 1.5 || body.AnomalyMultiplier > 50:
		writeError(w, r, http.StatusBadRequest, "the anomaly multiplier is 1.5 to 50")
		return
	case body.AnomalyMinCount < 1 || body.AnomalyMinCount > 100000:
		writeError(w, r, http.StatusBadRequest, "the anomaly minimum is 1 to 100000")
		return
	}
	if err := s.db.PutInsiderRiskSettings(r.Context(), p.TenantID, body, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "insider_risk.settings", "insider_risk_settings", p.TenantID.String(), map[string]any{
		"repeat_window_days": body.RepeatWindowDays, "repeat_threshold": body.RepeatThreshold,
		"correlation_window_hours": body.CorrelationWindowHours, "anomaly_multiplier": body.AnomalyMultiplier,
		"anomaly_min_count": body.AnomalyMinCount,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"settings": body, "notice": RuleNotice})
}

type repeatRow struct {
	store.RepeatOffender
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
}

// handleRepeatOffenders: GET /api/v1/insider-risk/repeat-offenders.
func (s *Server) handleRepeatOffenders(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	st, err := s.db.GetInsiderRiskSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.db.RepeatOffenders(r.Context(), p.TenantID, time.Now().AddDate(0, 0, -st.RepeatWindowDays), st.RepeatThreshold, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	out := make([]repeatRow, len(rows))
	for i, x := range rows {
		out[i] = repeatRow{RepeatOffender: x}
		out[i].UserRef, out[i].UserPseudonymous = view.User(x.UserRef, false)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"people": out, "window_days": st.RepeatWindowDays, "threshold": st.RepeatThreshold, "notice": RuleNotice,
	})
}

type anomalyRow struct {
	store.RiskAnomaly
	UserPseudonymous bool   `json:"user_pseudonymous,omitempty"`
	Title            string `json:"title"`
}

func (s *Server) handleListAnomalies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "open" && status != "reviewed" && status != "dismissed" {
		writeError(w, r, http.StatusBadRequest, "status must be open, reviewed or dismissed")
		return
	}
	rows, err := s.db.ListAnomalies(r.Context(), p.TenantID, status, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	titles := map[string]string{}
	for _, d := range risk.Detectors {
		titles[d.Name] = d.Title
	}
	view := s.peopleView(r)
	out := make([]anomalyRow, len(rows))
	for i, x := range rows {
		out[i] = anomalyRow{RiskAnomaly: x, Title: titles[x.Detector]}
		out[i].UserRef, out[i].UserPseudonymous = view.User(x.UserRef, false)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"anomalies": out, "detectors": risk.Detectors, "notice": RuleNotice})
}

// handleDetectAnomalies runs the detectors for today now, rather than
// waiting for the sweep. An administrator's act; it only writes review rows.
func (s *Server) handleDetectAnomalies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	n, err := insider.Detect(r.Context(), s.db, s.notify, p.TenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "insider_risk.detect", "risk_anomalies", p.TenantID.String(), map[string]any{"new": n})
	writeJSON(w, r, http.StatusOK, map[string]any{"new": n, "notice": RuleNotice})
}

type anomalyReviewBody struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// handleReviewAnomaly records that a person looked: reviewed or dismissed.
func (s *Server) handleReviewAnomaly(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	var body anomalyReviewBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if body.Status != "reviewed" && body.Status != "dismissed" {
		writeError(w, r, http.StatusBadRequest, "status must be reviewed or dismissed")
		return
	}
	if utf8.RuneCountInString(body.Note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "the note is limited to 1000 characters")
		return
	}
	if err := s.db.ReviewAnomaly(r.Context(), p.TenantID, id, p.UserID, body.Status, strings.TrimSpace(body.Note)); err != nil {
		if errors.Is(err, store.ErrAnomalyNotFound) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "insider_risk.review", "risk_anomaly", id.String(), map[string]any{"status": body.Status})
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "status": body.Status})
}

// repeatCounts is the repeat-offender count of each person on incidents
// who reached the threshold, keyed by the recorded reference.
func (s *Server) repeatCounts(r *http.Request, tenantID uuid.UUID, incidents []store.Incident) (map[string]int, error) {
	refs := make([]string, 0, len(incidents))
	seen := map[string]bool{}
	for _, inc := range incidents {
		if inc.UserRef != "" && !seen[inc.UserRef] {
			seen[inc.UserRef] = true
			refs = append(refs, inc.UserRef)
		}
	}
	if len(refs) == 0 {
		return map[string]int{}, nil
	}
	st, err := s.db.GetInsiderRiskSettings(r.Context(), tenantID)
	if err != nil {
		return nil, err
	}
	return s.db.RepeatOffenderSet(r.Context(), tenantID, refs, time.Now().AddDate(0, 0, -st.RepeatWindowDays), st.RepeatThreshold)
}

// handleIncidentChain: GET /api/v1/incidents/{id}/chain -- the incidents
// for the same person or the same file across channels inside the
// correlation window, and the file's own steps.
func (s *Server) handleIncidentChain(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.db.GetInsiderRiskSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	links, steps, err := s.db.IncidentChain(r.Context(), p.TenantID, inc, time.Duration(st.CorrelationWindowHours)*time.Hour)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	revealed, err := s.db.RevealedIncidents(r.Context(), p.TenantID, []uuid.UUID{id})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	open := revealed[id]
	channels := map[string]bool{}
	for i := range links {
		links[i].UserRef, _ = view.User(links[i].UserRef, open && links[i].SamePerson)
		if links[i].Channel != "" {
			channels[links[i].Channel] = true
		}
	}
	for i := range steps {
		steps[i].UserRef, _ = view.User(steps[i].UserRef, false)
		steps[i].ObjectPath = view.Path(steps[i].ObjectPath, false)
		channels[steps[i].Channel] = true
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"incidents": links, "steps": steps, "cross_channel": len(channels) > 1,
		"window_hours": st.CorrelationWindowHours, "notice": RuleNotice,
	})
}

// handlePersonTimeline: GET /api/v1/timeline/person?incident=|anomaly=|user=.
// The person is named by an incident or an indicator they are on, so a
// pseudonymised workspace never has to put a real name in a URL; a bare
// user= is accepted only where names are shown anyway.
func (s *Server) handlePersonTimeline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	view := s.peopleView(r)
	var ref string
	switch {
	case q.Get("incident") != "":
		id, err := uuid.Parse(q.Get("incident"))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed incident id")
			return
		}
		inc, err := s.db.GetIncident(r.Context(), p.TenantID, id)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		ref = inc.UserRef
	case q.Get("anomaly") != "":
		id, err := uuid.Parse(q.Get("anomaly"))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed indicator id")
			return
		}
		a, err := s.db.GetAnomaly(r.Context(), p.TenantID, id)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		ref = a.UserRef
	case q.Get("user") != "":
		if view.Pseudonymous() {
			writeError(w, r, http.StatusBadRequest, "this workspace shows people under pseudonyms; open a person's timeline from an incident or an indicator")
			return
		}
		ref = q.Get("user")
	default:
		writeError(w, r, http.StatusBadRequest, "name an incident, an indicator or a user")
		return
	}
	if ref == "" {
		writeError(w, r, http.StatusNotFound, "no person is recorded on that incident")
		return
	}
	days := 30
	entries, err := s.db.PersonTimeline(r.Context(), p.TenantID, ref, time.Now().AddDate(0, 0, -days), queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	shown, pseudo := view.User(ref, false)
	for i := range entries {
		entries[i].UserRef = shown
		entries[i].ObjectPath = view.Path(entries[i].ObjectPath, false)
	}
	st, _ := s.db.GetInsiderRiskSettings(r.Context(), p.TenantID)
	counts, _ := s.db.RepeatOffenderSet(r.Context(), p.TenantID, []string{ref}, time.Now().AddDate(0, 0, -st.RepeatWindowDays), st.RepeatThreshold)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"user_ref": shown, "user_pseudonymous": pseudo, "days": days, "entries": entries,
		"repeat_offender": counts[ref] > 0, "notice": RuleNotice,
	})
}

// handleFileTimeline: GET /api/v1/timeline/file?sha256=|incident=.
func (s *Server) handleFileTimeline(w http.ResponseWriter, r *http.Request) {
	p, ok := s.insiderReader(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	sum := strings.ToLower(q.Get("sha256"))
	if sum == "" && q.Get("incident") != "" {
		id, err := uuid.Parse(q.Get("incident"))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed incident id")
			return
		}
		if sum, err = s.db.FirstFileHash(r.Context(), p.TenantID, id); err != nil {
			s.fail(w, r, err)
			return
		}
		if sum == "" {
			writeError(w, r, http.StatusNotFound, "the incident's events carry no file hash")
			return
		}
	}
	if !sha256RE.MatchString(sum) {
		writeError(w, r, http.StatusBadRequest, "sha256 must be 64 hex characters")
		return
	}
	entries, err := s.db.FileTimeline(r.Context(), p.TenantID, sum, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	channels := map[string]bool{}
	for i := range entries {
		entries[i].UserRef, _ = view.User(entries[i].UserRef, false)
		entries[i].ObjectPath = view.Path(entries[i].ObjectPath, false)
		channels[entries[i].Channel] = true
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"sha256": sum, "entries": entries, "channels": len(channels), "notice": RuleNotice,
	})
}
