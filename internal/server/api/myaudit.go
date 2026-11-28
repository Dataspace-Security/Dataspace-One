package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleMyAudit lists the caller's own audit log, newest first.
//
// GET /api/v1/me/audit?since=&until=&action=&before=<seq>&limit=
//
// Self-scoped by construction, the same property handleMyEvents pins: the
// actor is always the caller's own email from the authenticated session,
// never a request parameter, so there is no way to ask this endpoint for
// anyone else's rows. The fleet-wide /audit stays auditor-gated -- it
// records who viewed match evidence and who was refused it, and reading
// colleagues' rows is a governance function. Reading one's own rows is not:
// it is the self-history surface, and an analyst, who has no /audit access
// at all, has no self-history anywhere else in this console.
//
// No role gate beyond tenancy: every role may read its own rows, which is
// the point of the endpoint.
func (s *Server) handleMyAudit(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	q := r.URL.Query()
	filter := store.AuditFilter{
		// The only actor this query may ever ask for.
		ActorEmail: p.Email,
		Action:     q.Get("action"),
		TargetType: q.Get("target_type"),
		TargetID:   q.Get("target_id"),
		Limit:      store.AuditPageSize(queryLimit(r)),
	}

	for _, tf := range []struct {
		name string
		dst  **time.Time
	}{
		{"since", &filter.Since},
		{"until", &filter.Until},
	} {
		raw := q.Get(tf.name)
		if raw == "" {
			continue
		}
		t, perr := time.Parse(time.RFC3339Nano, raw)
		if perr != nil {
			writeError(w, r, http.StatusBadRequest, tf.name+" must be RFC3339")
			return
		}
		*tf.dst = &t
	}

	// The cursor is a sequence number, not a timestamp: seq is unique per
	// tenant and occurred_at is not, the same reason the fleet endpoint keys
	// on it. Malformed cursors are refused, not ignored -- a silently ignored
	// cursor would return the head of the log forever and paging would never
	// terminate.
	if raw := q.Get("before"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "before must be a sequence number")
			return
		}
		filter.Before = &n
	}

	entries, err := s.db.ListAuditEntries(r.Context(), p.TenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	rows := make([]auditRow, 0, len(entries))
	for _, e := range entries {
		row := auditRowFromEntry(e)
		// Addresses and clients are shown to admins and auditors only
		// (gaps-p8, GC2), even on a person's own entries.
		row.IP, row.UserAgent = "", ""
		rows = append(rows, row)
	}

	body := map[string]any{"entries": rows}
	// The cursor, present only when this page was full.
	if len(rows) == filter.Limit {
		body["next_before"] = rows[len(rows)-1].Seq
	}
	writeJSON(w, r, http.StatusOK, body)
}
