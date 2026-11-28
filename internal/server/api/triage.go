package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// triageOr403 is the guard the triage endpoints share.
//
// An auditor may read every incident and change none of them. That is the point
// of the role: someone reviewing whether cases were handled properly must not be
// able to handle them.
func (s *Server) triageOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, uuid.UUID, bool) {
	// incident.triage is held by owner, admin and analyst and not by the
	// auditor, which is what the old role check said (see internal/server/rbac).
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return tenancy.Principal{}, uuid.Nil, false
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return tenancy.Principal{}, uuid.Nil, false
	}
	return p, id, true
}

type assignRequest struct {
	// AssignedTo is the user to hand the case to. Null unassigns.
	AssignedTo *uuid.UUID `json:"assigned_to"`
}

// handleAssignIncident gives an incident an owner.
func (s *Server) handleAssignIncident(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}

	var req assignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	// The assignee has to be a real user in this tenant. RLS means a foreign
	// tenant's id simply does not resolve, so this check reports it as a bad
	// request rather than letting the foreign key fail as a 500.
	if req.AssignedTo != nil {
		u, err := s.db.FindUserByID(r.Context(), p.TenantID, *req.AssignedTo)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "no such user in this tenant")
			return
		}
		// Only someone who can work the case: an auditor changes nothing, and
		// a suspended member cannot sign in. Either would leave the incident
		// owned and untouched, looking handled.
		switch {
		case u.Disabled:
			writeError(w, r, http.StatusBadRequest, u.Email+" is suspended and cannot work an incident")
			return
		case !canTriageRole(u.Role):
			writeError(w, r, http.StatusBadRequest, u.Email+" is an "+u.Role+" and cannot work an incident; assign an owner, admin or analyst")
			return
		}
	}

	if err := s.db.AssignIncident(r.Context(), p.TenantID, incidentID, req.AssignedTo); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	// Tell the new owner, unless they assigned it to themselves.
	if req.AssignedTo != nil && *req.AssignedTo != p.UserID {
		s.notifyAssigned(r, p, incidentID, *req.AssignedTo)
	}

	s.auditOn(r, p, "incident.assign", "incident", incidentID.String(),
		map[string]any{"assigned_to": req.AssignedTo})
	if req.AssignedTo != nil {
		s.revealOnOpen(r, p, incidentID, "assign")
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assigned_to": req.AssignedTo})
}

type statusRequest struct {
	Status string `json:"status"`
}

// handleSetIncidentStatus reopens an incident or moves it into investigation.
//
// Resolving is a different endpoint on purpose: closing a case requires a
// resolution, and a status field that could reach "resolved" with the
// resolution left null would make every false-positive-rate figure in the
// compliance reporting wrong.
func (s *Server) handleSetIncidentStatus(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}

	var req statusRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Status != "new" && req.Status != "investigating" && req.Status != "waiting" {
		writeError(w, r, http.StatusBadRequest,
			"status must be new, investigating or waiting; use /resolve to close an incident")
		return
	}

	if err := s.db.SetIncidentStatus(r.Context(), p.TenantID, incidentID, req.Status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "incident.status", "incident", incidentID.String(),
		map[string]any{"status": req.Status})
	if req.Status == "investigating" {
		s.revealOnOpen(r, p, incidentID, "investigate")
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"status": req.Status})
}

type noteRequest struct {
	Body string `json:"body"`
}

// handleAddIncidentNote appends to an incident's written record.
func (s *Server) handleAddIncidentNote(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}

	var req noteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		writeError(w, r, http.StatusBadRequest, "a note cannot be empty")
		return
	}
	// Characters, as the input counts them -- not bytes, which charged three
	// for every Devanagari letter and refused a 3,000-character note as
	// "over 8000".
	if utf8.RuneCountInString(body) > 8000 {
		writeError(w, r, http.StatusBadRequest, "a note is limited to 8000 characters")
		return
	}

	note, err := s.db.AddIncidentNote(r.Context(), p.TenantID, incidentID, p.UserID, p.Email, body)
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The note body is not copied into the audit detail. It is already stored,
	// immutably, in a table the audit log points at -- and an analyst's note can
	// quote a filename or a user, which does not need a second copy in a
	// hash-chained log that is retained differently.
	s.auditOn(r, p, "incident.note", "incident", incidentID.String(),
		map[string]any{"note_id": note.ID})
	writeJSON(w, r, http.StatusCreated, note)
}

// handleListIncidentNotes returns an incident's record. Readable by any role:
// an auditor's whole job is reading these.
func (s *Server) handleListIncidentNotes(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}

	notes, err := s.db.ListIncidentNotes(r.Context(), tenantID, incidentID)
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if notes == nil {
		notes = []store.IncidentNote{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"notes": notes})
}

// --- Evidence -------------------------------------------------------------

// handleEventEvidence returns the redacted match evidence for one event.
//
// This is the only endpoint in the product gated on something beyond tenancy.
// users.may_view_evidence is a grant an admin makes deliberately, separate from
// the role, because triaging an incident and reading masked fragments of the
// data that caused it are different things -- an analyst can do the first all
// day without ever needing the second, and a privacy reviewer will ask which
// named individuals hold the grant.
//
// Every read is audited, including the refusals. "Who looked at evidence, and
// when" is the question this record exists to answer, and a log that only
// records the successful attempts answers a different, less useful one.
func (s *Server) handleEventEvidence(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed event id")
		return
	}

	if !p.MayViewEvidence {
		s.auditOn(r, p, "evidence.denied", "event", eventID.String(), nil)
		writeError(w, r, http.StatusForbidden,
			"viewing match evidence requires a separate grant")
		return
	}

	evidence, err := s.db.EventEvidence(r.Context(), p.TenantID, eventID)
	switch {
	case errors.Is(err, store.ErrNoEvidence):
		// 404 rather than an empty body: "no evidence was captured" and "here
		// is nothing" read identically to a client and mean different things.
		writeError(w, r, http.StatusNotFound, "no evidence was captured for that event")
		return
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}

	// The agent produced a JSON array of masked values, and this is where
	// that promise is checked rather than assumed: every "redacted" value
	// is held to the shape the detectors' own masking produces before it is
	// shown (maskedEvidence). Something that is not that array is not shown.
	evidence, err = maskedEvidence(evidence)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no readable evidence was captured for that event")
		return
	}

	s.auditOn(r, p, "evidence.view", "event", eventID.String(), nil)

	w.Header().Set("Content-Type", "application/json")
	// Belt and braces against an intermediary caching the one response in the
	// product that is access-controlled per user rather than per tenant.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(evidence)
}

// canTriageRole is the built-in roles triageOr403 lets work an incident, for
// the other side of an assignment: who it may be handed to. It checks the
// assignee's built-in role set, the same one incident.triage admits in the
// rbac matrix (owner, admin, analyst -- not the auditor), so the two sides of
// an assignment can never drift apart.
func canTriageRole(role string) bool {
	return rbac.BuiltIn(role).Has(rbac.IncidentTriage)
}
