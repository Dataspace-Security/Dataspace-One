package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// docs/features/10-identity-access-administration.md's "End-user
// transparency / self-service" gap: every decision in this product is
// administrator-facing today, and nothing lets the person whose action was
// flagged see their own history or understand why, beyond the on-screen
// message at the moment it happened.
//
// This is the narrower slice of that gap, not the whole of it. It answers
// "what does the console show ME, the person signed in right now" -- and
// says so honestly, because most people a policy actually affects (the
// employee whose USB copy was blocked) have no console account at all;
// ActorUser is an OS username the agent reports, not a login. A monitored
// workforce with no console access of its own needs a separate,
// lower-privilege identity path tied to that reported identity, not an
// extension of the admin/analyst/auditor login this handler reuses -- that
// is a distinct, larger design this change does not attempt, the same way
// DSAR punted erasure rather than build it same-day alongside export.
//
// What it does deliver now: any authenticated console user -- an admin or
// analyst is also, on their own laptop, someone a policy can flag -- can see
// exactly what this product recorded about their own activity and why,
// without asking a colleague to look it up for them.

// handleMyEvents lists the caller's own events, newest first.
//
// GET /api/v1/me/events?before=<RFC3339>
//
// Self-scoped by construction: the actor is always the caller's own email
// from the authenticated session, never a request parameter, so there is no
// way to ask this endpoint for anyone else's history. That is the whole
// difference between this and the ordinary event list -- same underlying
// query (ListEvents), a narrower audience.
//
// The match is on the caller's email as either side: an event that names
// them as its actor_user, and an event whose claimed, unverified mailbox
// addresses them (the Outlook add-in records the mailbox the caller's own
// mailbox claimed, with nothing verified). The claimed side still shows
// unverified, not as the user -- the endpoint finds both, the page labels
// each.
func (s *Server) handleMyEvents(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// PRD 40: a workspace may keep the portal to requests only. The
	// employee role then sees no events here; console roles still do, since
	// the event list is theirs anyway.
	if p.Role == roleEmployee {
		st, err := s.db.GetSelfServiceSettings(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !st.ShowOwnEvents {
			writeJSON(w, r, http.StatusOK, map[string]any{"events": []store.Event{}, "hidden": true})
			return
		}
	}

	filter := store.EventFilter{
		SelfActor: p.Email,
		Limit:     store.EventPageSize(queryLimit(r)),
	}
	if raw := r.URL.Query().Get("before"); raw != "" {
		t, perr := time.Parse(time.RFC3339Nano, raw)
		if perr != nil {
			writeError(w, r, http.StatusBadRequest, "before must be RFC3339")
			return
		}
		filter.Before = &t
	}

	events, err := s.db.ListEvents(r.Context(), p.TenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if events == nil {
		events = []store.Event{}
	}

	body := map[string]any{"events": events}
	if len(events) == filter.Limit {
		body["next_before"] = events[len(events)-1].OccurredAt.Format(time.RFC3339Nano)
	}
	writeJSON(w, r, http.StatusOK, body)
}
