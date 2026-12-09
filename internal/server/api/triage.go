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
	// ExpectedStatus and ExpectedAssignedTo are what the console last saw,
	// both optional. ExpectedAssignedTo absent checks nothing; "" expects the
	// incident unassigned; a user id expects that owner. A mismatch is 409.
	ExpectedStatus     string  `json:"expected_status"`
	ExpectedAssignedTo *string `json:"expected_assigned_to"`
}

// incidentPrecondition reads the optional expected status and owner a
// triage write carries, answering 400 itself for a value it refuses.
func incidentPrecondition(w http.ResponseWriter, r *http.Request, status string, owner *string) (store.IncidentPrecondition, bool) {
	var pc store.IncidentPrecondition
	if status != "" {
		if !store.IsIncidentStatus(status) {
			writeError(w, r, http.StatusBadRequest, "expected_status must be one of "+strings.Join(store.IncidentStatuses, ", "))
			return pc, false
		}
		pc.Status = status
	}
	if owner != nil {
		pc.CheckOwner = true
		if *owner != "" {
			id, err := uuid.Parse(*owner)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "malformed expected_assigned_to")
				return pc, false
			}
			pc.Owner = &id
		}
	}
	return pc, true
}

// statusPhrase is how the conflict message names an incident's status now.
func statusPhrase(status string) string {
	if status == "waiting" {
		return "waiting on someone"
	}
	return status
}

// writeIncidentWriteError answers a failed triage write: 404 for an incident
// the tenant does not have, 409 with code incident_changed when the write's
// precondition no longer held (the console tells the person and reloads),
// and the ordinary failure otherwise.
func (s *Server) writeIncidentWriteError(w http.ResponseWriter, r *http.Request, err error) {
	var (
		changed *store.ErrIncidentChanged
		illegal *store.ErrIncidentTransition
	)
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, store.ErrIncidentNotFound):
		writeError(w, r, http.StatusNotFound, "not found")
	case errors.As(err, &illegal):
		// 409, not 400: the request was well formed, and would have been
		// accepted from another status. allowed is where it can go from here,
		// so a client can offer those instead.
		writeErrorCode(w, r, http.StatusConflict, "invalid_transition",
			"An incident that is "+statusPhrase(illegal.From)+" cannot be moved to "+statusPhrase(illegal.To)+".",
			map[string]any{"current_status": illegal.From, "allowed": illegal.Allowed})
	case errors.As(err, &changed):
		extra := map[string]any{"current_status": changed.Status}
		if changed.AssignedTo != nil {
			extra["current_assigned_to"] = changed.AssignedTo.String()
		}
		writeErrorCode(w, r, http.StatusConflict, "incident_changed",
			"This incident changed in another tab or by someone else (it is now "+
				statusPhrase(changed.Status)+"). Nothing was changed; reload it and try again.", extra)
	default:
		s.fail(w, r, err)
	}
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

	pc, ok := incidentPrecondition(w, r, req.ExpectedStatus, req.ExpectedAssignedTo)
	if !ok {
		return
	}
	if err := s.db.AssignIncidentIf(r.Context(), p.TenantID, incidentID, req.AssignedTo, pc); err != nil {
		s.writeIncidentWriteError(w, r, err)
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
	// Reason is why, in the analyst's words, optional. Kept on the status
	// history row (0451), not in the audit detail: it can name people.
	Reason string `json:"reason"`
	// ExpectedStatus is the status the console last saw, optional. When it no
	// longer holds the change is refused with 409: setting a status clears a
	// resolution, so a stale tab must not reopen a case someone just closed.
	ExpectedStatus string `json:"expected_status"`
}

// handleSetIncidentStatus moves an incident along its lifecycle (PRD 51):
// triage it, investigate, park it waiting, escalate it, close a resolved one,
// or reopen one. Which moves are allowed from where is store's one transition
// table; a move it refuses is 409 invalid_transition with the moves that are.
//
// Resolving is a different endpoint on purpose: resolving a case requires a
// resolution, and a status field that could reach "resolved" with the
// resolution left null would make every false-positive-rate figure in the
// compliance reporting wrong. Closing is here because a closed case keeps the
// resolution it was resolved with.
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
	if !store.IsIncidentStatus(req.Status) || req.Status == store.IncidentResolved {
		writeError(w, r, http.StatusBadRequest,
			"status must be new, triaged, investigating, waiting, escalated or closed; use /resolve to resolve an incident")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 2000 {
		writeError(w, r, http.StatusBadRequest, "a reason is limited to 2000 characters")
		return
	}

	pc, ok := incidentPrecondition(w, r, req.ExpectedStatus, nil)
	if !ok {
		return
	}
	if err := s.db.SetIncidentStatusAs(r.Context(), p.TenantID, incidentID, req.Status,
		store.IncidentChange{Reason: reason}, pc); err != nil {
		s.writeIncidentWriteError(w, r, err)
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

	// Sealed at ingest under the deployment key (store.SealedEvidencePrefix);
	// rows from before that are the masked JSON as it came.
	if store.IsSealedEvidence(evidence) {
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "this evidence is sealed and no key encryption key is configured")
			return
		}
		evidence, err = s.sealer.Open(r.Context(), evidence[len(store.SealedEvidencePrefix):])
		if err != nil {
			s.fail(w, r, err)
			return
		}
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
