package api

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Reading the audit log.
//
// The table has been written since 0001 and read by nothing. AppendAudit puts
// rows in from twenty-seven distinct actions -- who viewed match evidence and
// who was refused it, who retired a device, who turned a policy off, who
// changed how long a tenant's data is kept -- and VerifyAuditChain confirms the
// chain is intact. Neither of those shows anybody what the rows say.
//
// So the product could prove its audit trail had not been tampered with and
// could not show it to the person asking. Under the RBI's cyber-security
// direction and the DPDP Act the trail is the thing an auditor asks to see, and
// "our DBA can run a query" is not an answer: the people who need it are
// exactly the people who do not have database credentials, which is the reason
// the table exists.

// auditRow is one entry as the console reads it.
type auditRow struct {
	// Seq is the position in the tenant's hash chain. Exposed because it is
	// what makes an entry citable -- "entry 4,812" -- and because it is the
	// cursor for the next page.
	Seq        int64           `json:"seq"`
	OccurredAt string          `json:"occurred_at"`
	Actor      string          `json:"actor,omitempty"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	Detail     json.RawMessage `json:"detail,omitempty"`
	// RowHash lets a reader re-derive the chain themselves with nothing but a
	// SHA-256 implementation, which is the property the text `detail` column
	// was chosen to preserve. Not a secret: it is a hash of fields already in
	// this response.
	RowHash string `json:"row_hash"`

	// gaps-p8 (GC2) enrichment. PrevHash is the predecessor's row_hash,
	// so one entry can be checked against the one before it. HashVersion 1
	// rows predate the enrichment: their role, address and client are
	// unknown (empty), and Result and Sensitive are derived from the action.
	PrevHash    string          `json:"prev_hash"`
	HashVersion int16           `json:"hash_version"`
	ActorRole   string          `json:"actor_role,omitempty"`
	IP          string          `json:"ip,omitempty"`
	UserAgent   string          `json:"user_agent,omitempty"`
	Result      string          `json:"result"`
	Sensitive   bool            `json:"sensitive"`
	Before      json.RawMessage `json:"before,omitempty"`
	After       json.RawMessage `json:"after,omitempty"`
}

// auditRowFromEntry renders one log entry the way the console reads it.
// handleListAudit and handleMyAudit share it: a second, drifted copy of the
// field mapping would mean the same entry looks different on two pages.
func auditRowFromEntry(e store.AuditEntry) auditRow {
	return auditRow{
		Seq: e.Seq, OccurredAt: e.OccurredAt.Format(time.RFC3339Nano),
		Actor: e.ActorEmail, Action: e.Action,
		TargetType: e.TargetType, TargetID: e.TargetID,
		Detail: e.Detail, RowHash: hex.EncodeToString(e.RowHash),
		PrevHash: hex.EncodeToString(e.PrevHash), HashVersion: e.HashVersion,
		ActorRole: e.ActorRole, IP: e.IP, UserAgent: e.UserAgent,
		Result: e.Result, Sensitive: e.Sensitive, Before: e.Before, After: e.After,
	}
}

// handleListAudit returns the tenant's audit log, newest first.
//
// GET /api/v1/audit?action=&actor=&target_type=&target_id=&since=&until=&before=&limit=&count=1
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}

	filter, msg := auditFilterFromQuery(r)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	filter.Limit = store.AuditPageSize(queryLimit(r))

	entries, err := s.db.ListAuditEntries(r.Context(), p.TenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	rows := make([]auditRow, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, auditRowFromEntry(e))
	}

	body := map[string]any{"entries": rows}
	// The people, devices, policies and incidents the page names by id, so
	// the console shows "INC-0006" or an email rather than a UUID (AUD-2).
	// Best effort: a failed lookup leaves the ids as they are.
	if names, err := s.db.AuditNames(r.Context(), p.TenantID, auditPageIDs(entries)); err == nil {
		body["names"] = names
	} else {
		s.log.Warn("audit names lookup failed", "err", err)
	}
	// count=1: how many entries the filters match in all, so the console can
	// say "1–25 of 1,240" rather than "of 100+" (AUD-4). Asked for only with
	// a first page; a count past store.AuditCountMax says so with
	// total_capped.
	if r.URL.Query().Get("count") == "1" {
		n, capped, err := s.db.CountAuditEntries(r.Context(), p.TenantID, filter)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		body["total"] = n
		body["total_capped"] = capped
	}
	// The cursor, present only when this page was full. Absent means the reader
	// has reached the beginning of the log, which they cannot otherwise work
	// out without asking for one more page.
	if len(rows) == filter.Limit {
		if filter.Ascending {
			body["next_after"] = rows[len(rows)-1].Seq
		} else {
			body["next_before"] = rows[len(rows)-1].Seq
		}
	}
	writeJSON(w, r, http.StatusOK, body)
}

// handleAuditActions lists the action names this tenant's log contains.
//
// Read from the data rather than from a list in the source. The two drift, and
// the direction matters: an action missing from a hardcoded list is one an
// auditor cannot search for and will conclude never happened.
func (s *Server) handleAuditActions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	actions, err := s.db.AuditActions(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if actions == nil {
		actions = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"actions": actions})
}

// auditPageIDs collects the distinct ids an audit page mentions: each
// target id, and every string in the detail, before and after that parses
// as a UUID (an "assigned_to", a "user_id"), up to store.AuditNamesMax.
func auditPageIDs(entries []store.AuditEntry) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	add := func(s string) {
		if len(out) >= store.AuditNamesMax || len(s) != 36 {
			return
		}
		id, err := uuid.Parse(s)
		if err != nil || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 3 {
			return
		}
		switch t := v.(type) {
		case string:
			add(t)
		case []any:
			for _, x := range t {
				walk(x, depth+1)
			}
		case map[string]any:
			for _, x := range t {
				walk(x, depth+1)
			}
		}
	}
	for _, e := range entries {
		add(e.TargetID)
		for _, raw := range []json.RawMessage{e.Detail, e.Before, e.After} {
			if len(raw) == 0 {
				continue
			}
			var v any
			if json.Unmarshal(raw, &v) == nil {
				walk(v, 0)
			}
		}
	}
	return out
}
