package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The public status page.
//
// GET /api/v1/status is served without sign-in and returns nothing about any
// tenant: component health, ninety days of history per component, and the
// incidents the operator wrote. The writes are platform-level -- an incident
// is a message to every tenant -- so they are guarded by a deployment flag
// (-status-admin-token) rather than a console role. There is no tenant
// principal that should be able to declare an outage for everyone else, and
// no tenant audit log the write belongs in; it goes to the server log.

type statusComponentRow struct {
	Name   string `json:"name"`
	Note   string `json:"note"`
	Status string `json:"status"` // ok | degraded | outage
	// Uptime90d is the share of sampling ticks that answered ok, or null
	// before the first tick has been recorded.
	Uptime90d *float64 `json:"uptime_90d"`
	// History is one cell per day, oldest first: ok | degraded | outage |
	// none, where none is a day with no samples.
	History []string `json:"history"`
}

type statusUpdateRow struct {
	State     string    `json:"state"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

type statusIncidentRow struct {
	ID         uuid.UUID         `json:"id"`
	Title      string            `json:"title"`
	Region     string            `json:"region"`
	State      string            `json:"state"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Postmortem string            `json:"postmortem,omitempty"`
	Updates    []statusUpdateRow `json:"updates"`
}

type statusResponse struct {
	Overall    string               `json:"overall"`
	UpdatedAt  time.Time            `json:"updated_at"`
	Region     string               `json:"region"`
	Components []statusComponentRow `json:"components"`
	Incidents  []statusIncidentRow  `json:"incidents"`
}

func statusIncidentJSON(inc store.StatusIncident) statusIncidentRow {
	row := statusIncidentRow{
		ID: inc.ID, Title: inc.Title, Region: inc.Region, State: inc.State,
		CreatedAt: inc.CreatedAt, UpdatedAt: inc.UpdatedAt, Postmortem: inc.Postmortem,
		Updates: []statusUpdateRow{},
	}
	for _, u := range inc.Updates {
		row.Updates = append(row.Updates, statusUpdateRow{State: u.State, Text: u.Body, CreatedAt: u.CreatedAt})
	}
	return row
}

// statusSnapshot builds the public status body. It is the single source for
// both GET /api/v1/status and the HTML page, so the two cannot disagree about
// what is public.
func (s *Server) statusSnapshot(ctx context.Context) (statusResponse, error) {
	snap, err := s.status.Snapshot(ctx)
	if err != nil {
		return statusResponse{}, err
	}

	resp := statusResponse{
		Overall:    string(snap.Overall()),
		UpdatedAt:  snap.At,
		Region:     snap.Region,
		Components: make([]statusComponentRow, 0, len(snap.Components)),
		Incidents:  make([]statusIncidentRow, 0, len(snap.Incidents)),
	}
	for _, c := range snap.Components {
		row := statusComponentRow{Name: c.Name, Note: c.Note, Status: string(c.Status),
			History: make([]string, status.HistoryDays)}
		for i := range row.History {
			row.History[i] = "none"
		}
		if h, ok := snap.Histories[c.Name]; ok {
			for i, d := range h.Days {
				if d != "" && i < len(row.History) {
					row.History[i] = string(d)
				}
			}
			if h.Samples > 0 {
				up := 100 * float64(h.OKSamples) / float64(h.Samples)
				row.Uptime90d = &up
			}
		}
		resp.Components = append(resp.Components, row)
	}
	for _, inc := range snap.Incidents {
		resp.Incidents = append(resp.Incidents, statusIncidentJSON(inc))
	}
	return resp, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	resp, err := s.statusSnapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Public and cheap to recompute: let a browser or a CDN hold it for the
	// same thirty seconds the server does.
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, r, http.StatusOK, resp)
}

// statusAdminOr401 checks the platform-level token on the incident writes,
// writing the refusal itself. 503 when no token is configured: the endpoint
// then cannot be used at all, which the response should say rather than
// pretending every credential is wrong.
func (s *Server) statusAdminOr401(w http.ResponseWriter, r *http.Request) bool {
	if s.statusAdminToken == "" {
		writeError(w, r, http.StatusServiceUnavailable, "status incidents are not configured: set -status-admin-token")
		return false
	}
	// Throttled per source before the compare, exactly as platformAuthorized
	// is and on the same budget: a platform-level secret that can be guessed
	// at line rate is weaker than the one that was generated, and a
	// deployment-wide incident banner is what a correct guess buys.
	key := "status:" + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, platformRateLimitWindow, time.Now())
	if err != nil {
		s.attemptBudgetUnavailable(w, r, err)
		return false
	}
	if attempts > platformRateLimitMax {
		w.Header().Set("Retry-After", strconv.Itoa(int(platformRateLimitWindow.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	}
	token, ok := bearerToken(r)
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.statusAdminToken)) != 1 {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return false
	}
	return true
}

type statusIncidentRequest struct {
	Title  string `json:"title"`
	Region string `json:"region"`
	State  string `json:"state"`
	Text   string `json:"text"`
}

func validStatusState(state string) bool {
	for _, want := range store.StatusIncidentStates {
		if state == want {
			return true
		}
	}
	return false
}

// handleCreateStatusIncident opens an incident with its first update.
func (s *Server) handleCreateStatusIncident(w http.ResponseWriter, r *http.Request) {
	if !s.statusAdminOr401(w, r) {
		return
	}
	var req statusIncidentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Title, req.Text = strings.TrimSpace(req.Title), strings.TrimSpace(req.Text)
	if req.Title == "" || req.Text == "" {
		writeError(w, r, http.StatusBadRequest, "title and text are required")
		return
	}
	if req.State == "" {
		req.State = "investigating"
	}
	if !validStatusState(req.State) {
		writeError(w, r, http.StatusBadRequest, "state must be one of investigating, identified, monitoring, resolved")
		return
	}
	if req.Region == "" {
		req.Region = s.status.Region()
	}

	inc, err := s.db.CreateStatusIncident(r.Context(), req.Title, req.Region, req.State, req.Text, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.status.Invalidate()
	s.log.Info("status incident opened", "incident", inc.ID, "title", inc.Title, "state", inc.State,
		"request_id", RequestIDFrom(r.Context()))
	writeJSON(w, r, http.StatusCreated, statusIncidentJSON(inc))
}

type statusUpdateRequest struct {
	State string `json:"state"`
	Text  string `json:"text"`
}

// handleAddStatusUpdate appends to an incident's timeline and moves its state.
func (s *Server) handleAddStatusUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.statusAdminOr401(w, r) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	var req statusUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if req.Text == "" || !validStatusState(req.State) {
		writeError(w, r, http.StatusBadRequest, "text and a state of investigating, identified, monitoring or resolved are required")
		return
	}

	u, err := s.db.AddStatusUpdate(r.Context(), id, req.State, req.Text, time.Now())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.status.Invalidate()
	s.log.Info("status incident updated", "incident", id, "state", u.State,
		"request_id", RequestIDFrom(r.Context()))
	writeJSON(w, r, http.StatusCreated, statusUpdateRow{State: u.State, Text: u.Body, CreatedAt: u.CreatedAt})
}

type statusPostmortemRequest struct {
	Text string `json:"text"`
}

// handleStatusPostmortem writes the account after an incident is resolved.
func (s *Server) handleStatusPostmortem(w http.ResponseWriter, r *http.Request) {
	if !s.statusAdminOr401(w, r) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	var req statusPostmortemRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	text, err := status.CleanPostmortem(req.Text)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "a postmortem needs text, at most 4000 characters")
		return
	}
	err = s.db.SetStatusPostmortem(r.Context(), id, text, time.Now())
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, store.ErrStatusUnresolved) {
		writeError(w, r, http.StatusConflict, "a postmortem is written after the incident is resolved")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.status.Invalidate()
	s.log.Info("status postmortem written", "incident", id, "request_id", RequestIDFrom(r.Context()))
	writeJSON(w, r, http.StatusOK, map[string]any{"written": true})
}
