package api

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Four-eyes identity reveal (PRD 38). While the workspace shows pseudonyms
// and requires it (store.PrivacySettings.FourEyes), seeing who a case is
// about takes two people with incident.triage:
//
//	POST /api/v1/incidents/{id}/reveal-requests       {"reason"}   ask
//	GET  /api/v1/incidents/{id}/reveal-requests                    the case's requests
//	GET  /api/v1/reveal-requests                                   every request waiting
//	POST /api/v1/reveal-requests/{id}/approve          {"note"}    a different person approves
//	POST /api/v1/reveal-requests/{id}/deny             {"note"}
//	POST /api/v1/reveal-requests/{id}/cancel                       the asker withdraws
//
// The approver is never the asker, never an API token and never a service
// account: a token is a credential its minter holds, so it cannot be the
// second person. An approval shows the name for the workspace's reveal
// window and no longer. Asking, approving, denying and cancelling are each
// audited; an approval is also audited as the reveal it is.

// revealReasonMin and revealReasonMax mirror the 0441 CHECK.
const (
	revealReasonMin = 10
	revealReasonMax = 500
)

// revealRequestRow is a request as the console shows it.
type revealRequestRow struct {
	store.RevealRequest
	// Mine says the caller asked; CanDecide says the caller may approve or
	// deny it (a different person, signed in, with triage rights).
	Mine      bool `json:"mine"`
	CanDecide bool `json:"can_decide"`
}

// fourEyesOn reports whether the tenant requires two people to reveal.
func (s *Server) fourEyesOn(r *http.Request, tenantID uuid.UUID) (bool, store.PrivacySettings, error) {
	settings, err := s.db.PrivacySettings(r.Context(), tenantID)
	if err != nil {
		return false, settings, err
	}
	return settings.FourEyes(), settings, nil
}

// mayDecideReveal reports whether p could be the second person on a
// request someone else filed: a person signed in, not a machine.
func (s *Server) mayDecideReveal(r *http.Request, p tenancy.Principal) (bool, error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		return false, nil
	}
	_, active, machine, ok, err := s.db.MemberStanding(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		return false, err
	}
	return ok && active && !machine, nil
}

func (s *Server) revealRows(r *http.Request, p tenancy.Principal, list []store.RevealRequest) ([]revealRequestRow, error) {
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		return nil, err
	}
	person, err := s.mayDecideReveal(r, p)
	if err != nil {
		return nil, err
	}
	out := make([]revealRequestRow, len(list))
	for i, rq := range list {
		mine := rq.RequestedBy == p.UserID
		out[i] = revealRequestRow{RevealRequest: rq, Mine: mine,
			CanDecide: rq.Status == store.RevealPending && !mine && person && set.Has(rbac.IncidentTriage)}
	}
	return out, nil
}

// handleCreateRevealRequest: POST /api/v1/incidents/{id}/reveal-requests.
func (s *Server) handleCreateRevealRequest(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}
	on, _, err := s.fourEyesOn(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !on {
		writeError(w, r, http.StatusConflict,
			"this workspace does not require a second person to see a name; open the case instead")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(reason); n < revealReasonMin || n > revealReasonMax || !utf8.ValidString(reason) {
		writeError(w, r, http.StatusBadRequest,
			"say why you need to see who this case is about, in 10 to 500 characters")
		return
	}
	rq, err := s.db.CreateRevealRequest(r.Context(), p.TenantID, incidentID, p.UserID, reason, time.Now())
	switch {
	case errors.Is(err, store.ErrIncidentNotFound):
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	case errors.Is(err, store.ErrRevealPending):
		writeError(w, r, http.StatusConflict, "a reveal of this case is already waiting for a second person")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "incident.identity_reveal_request", "incident", incidentID.String(), map[string]any{
		"request": rq.ID.String(), "reason": reason, "expires_at": rq.ExpiresAt,
	})
	rows, err := s.revealRows(r, p, []store.RevealRequest{rq})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, rows[0])
}

// handleListIncidentRevealRequests: GET /api/v1/incidents/{id}/reveal-requests.
// Says whether the workspace requires two people, and the case's requests.
func (s *Server) handleListIncidentRevealRequests(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}
	on, settings, err := s.fourEyesOn(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.db.RevealRequests(r.Context(), p.TenantID, incidentID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.revealRows(r, p, list)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"requires_approval":   on,
		"reveal_window_hours": settings.RevealWindowHours,
		"requests":            rows,
	})
}

// handleListPendingRevealRequests: GET /api/v1/reveal-requests. Every
// request in the workspace waiting for a second person.
func (s *Server) handleListPendingRevealRequests(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	list, err := s.db.PendingRevealRequests(r.Context(), p.TenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.revealRows(r, p, list)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requests": rows})
}

// handleDecideRevealRequest: POST /api/v1/reveal-requests/{id}/{approve|deny}.
func (s *Server) handleDecideRevealRequest(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.require(w, r, rbac.IncidentTriage)
		if !ok {
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request id")
			return
		}
		verb := "deny"
		if approve {
			verb = "approve"
		}
		person, err := s.mayDecideReveal(r, p)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !person {
			s.auditOn(r, p, "incident.identity_reveal_refused", "reveal_request", id.String(),
				map[string]any{"why": "machine", "decision": verb})
			writeError(w, r, http.StatusForbidden,
				"a reveal is decided by a person signed in to the console, not by an API token or service account")
			return
		}
		on, settings, err := s.fourEyesOn(r, p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if approve && !on {
			// Switched off since the request was made: there is nothing to
			// approve, the case can simply be opened.
			writeError(w, r, http.StatusConflict, "this workspace no longer requires a second person; open the case instead")
			return
		}
		var req struct {
			Note string `json:"note"`
		}
		if r.ContentLength != 0 {
			if err := decodeJSON(w, r, &req); err != nil {
				writeError(w, r, http.StatusBadRequest, "malformed body")
				return
			}
		}
		note := strings.TrimSpace(req.Note)
		if utf8.RuneCountInString(note) > revealReasonMax {
			writeError(w, r, http.StatusBadRequest, "the note is limited to 500 characters")
			return
		}
		window := time.Duration(settings.RevealWindowHours) * time.Hour
		rq, err := s.db.DecideRevealRequest(r.Context(), p.TenantID, id, p.UserID, approve, note, time.Now(), window)
		switch {
		case errors.Is(err, store.ErrRevealRequestNotFound):
			writeError(w, r, http.StatusNotFound, "no such reveal request")
			return
		case errors.Is(err, store.ErrRevealSelfApproval):
			s.auditOn(r, p, "incident.identity_reveal_refused", "reveal_request", id.String(),
				map[string]any{"why": "self", "decision": verb})
			writeError(w, r, http.StatusForbidden, "a different person must decide a reveal you asked for")
			return
		case errors.Is(err, store.ErrRevealExpired):
			s.auditOn(r, p, "incident.identity_reveal_expired", "reveal_request", id.String(), nil)
			writeError(w, r, http.StatusConflict, "the request has expired; ask again")
			return
		case errors.Is(err, store.ErrRevealNotPending):
			writeError(w, r, http.StatusConflict, "the request has already been decided")
			return
		case err != nil:
			s.fail(w, r, err)
			return
		}
		detail := map[string]any{
			"request": rq.ID.String(), "requested_by": rq.RequestedBy.String(), "note": note,
		}
		resp := map[string]any{}
		if approve {
			detail["reveal_until"] = rq.RevealUntil
			s.auditOn(r, p, "incident.identity_reveal_approve", "incident", rq.IncidentID.String(), detail)
			// The reveal itself, under the action every earlier reveal used,
			// so "who saw whose name" is one query over the log.
			s.auditOn(r, p, "incident.identity_reveal", "incident", rq.IncidentID.String(), map[string]any{
				"via": "four_eyes", "request": rq.ID.String(), "requested_by": rq.RequestedBy.String(),
				"reveal_until": rq.RevealUntil,
			})
			ref, err := s.db.IncidentUserRef(r.Context(), p.TenantID, rq.IncidentID)
			if err == nil {
				resp["user_ref"] = ref
			}
		} else {
			s.auditOn(r, p, "incident.identity_reveal_deny", "incident", rq.IncidentID.String(), detail)
		}
		rows, err := s.revealRows(r, p, []store.RevealRequest{rq})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		resp["request"] = rows[0]
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// handleCancelRevealRequest: POST /api/v1/reveal-requests/{id}/cancel.
func (s *Server) handleCancelRevealRequest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	rq, err := s.db.CancelRevealRequest(r.Context(), p.TenantID, id, p.UserID, time.Now())
	switch {
	case errors.Is(err, store.ErrRevealRequestNotFound):
		writeError(w, r, http.StatusNotFound, "no such reveal request")
		return
	case errors.Is(err, store.ErrRevealNotRequester):
		writeError(w, r, http.StatusForbidden, "only the person who asked can withdraw the request")
		return
	case errors.Is(err, store.ErrRevealNotPending):
		writeError(w, r, http.StatusConflict, "the request has already been decided")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "incident.identity_reveal_cancel", "incident", rq.IncidentID.String(),
		map[string]any{"request": rq.ID.String()})
	rows, err := s.revealRows(r, p, []store.RevealRequest{rq})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, rows[0])
}
