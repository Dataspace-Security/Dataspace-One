package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validResolutions = map[string]bool{
	"false_positive": true,
	"true_positive":  true,
	"accepted_risk":  true,
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	status := r.URL.Query().Get("status")
	if status != "" && status != "open" && !store.IsIncidentStatus(status) {
		writeError(w, r, http.StatusBadRequest, "unknown status filter")
		return
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 1_000_000 {
			writeError(w, r, http.StatusBadRequest, "offset must be a whole number")
			return
		}
		offset = n
	}

	// The tenant structure as filter dimensions (0533): the incident's
	// device's business unit, department and location.
	org, ok := orgFilter(w, r)
	if !ok {
		return
	}
	incidents, err := s.db.ListIncidentsPage(r.Context(), tenantID, store.IncidentListQuery{
		Status: status, Limit: queryLimit(r), Offset: offset, Org: org,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// counts is every incident by status, not just this page, so the
	// inbox's tabs are right when the queue is longer than one page.
	counts, err := s.db.IncidentStatusCounts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// queue is the rest of the whole-tenant picture: how many match this
	// status (so the console can say "showing the first 500 of 1,240" and
	// offer more), and the open incidents past SLA or with no owner.
	queue, err := s.db.CountIncidentQueue(r.Context(), tenantID, status)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.incidentRows(r, incidents)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"incidents": rows, "counts": counts, "queue": queue})
}

type resolveRequest struct {
	Resolution string `json:"resolution"`
	// FPDetector and FPCause say what misfired, on a false positive only:
	// the detector the analyst blames and why (detector, destination,
	// policy, other). Both optional; they feed the tuning view.
	FPDetector string `json:"fp_detector"`
	FPCause    string `json:"fp_cause"`
	// ExpectedStatus is the status the console last saw, optional; a
	// mismatch is 409, so a stale tab cannot overwrite a colleague's verdict.
	ExpectedStatus string `json:"expected_status"`
	// Reason is the analyst's own words for the status history, optional.
	Reason string `json:"reason"`
}

// handleResolveIncident closes an incident with an analyst's verdict.
//
// The resolution is a fixed vocabulary because it is the raw material for the
// compliance evidence: "how many alerts were false positives" has to be a
// countable number, not a free-text field.
func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	// An auditor may read everything and change nothing: incident.triage is
	// not in the auditor's set.
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}

	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}

	var req resolveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !validResolutions[req.Resolution] {
		writeError(w, r, http.StatusBadRequest,
			"resolution must be false_positive, true_positive, or accepted_risk")
		return
	}

	detector, cause, err := checkFPDetail(req.Resolution, req.FPDetector, req.FPCause)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	pc, ok := incidentPrecondition(w, r, req.ExpectedStatus, nil)
	if !ok {
		return
	}
	if err := s.db.ResolveIncidentAs(r.Context(), p.TenantID, incidentID, store.Resolution{
		Resolution: req.Resolution, FPDetector: detector, FPCause: cause, Expect: pc,
		Change: store.IncidentChange{Reason: req.Reason},
	}, p.UserID); err != nil {
		s.writeIncidentWriteError(w, r, err)
		return
	}

	resolveDetail := map[string]any{"resolution": req.Resolution}
	if detector != "" {
		resolveDetail["fp_detector"] = detector
	}
	if cause != "" {
		resolveDetail["fp_cause"] = cause
	}
	s.auditOn(r, p, "incident.resolve", "incident", incidentID.String(), resolveDetail)

	s.emitIncidentResolved(r, p, incidentID, req.Resolution)

	writeJSON(w, r, http.StatusOK, map[string]any{"status": "resolved", "resolution": req.Resolution})
}

// emitIncidentResolved sends the incident.resolved webhook, for a single
// resolve and for each incident a bulk resolve closed alike, so an
// integration closing tickets on it does not miss the bulk ones. The notice
// names the incident and who closed it, never what was in it.
func (s *Server) emitIncidentResolved(r *http.Request, p tenancy.Principal, incidentID uuid.UUID, resolution string) {
	notice := map[string]any{
		"incident_id": incidentID.String(), "resolution": resolution,
		"resolved_by": p.Email, "link": s.webhooks.Link("/incidents"),
	}
	if inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID); err == nil {
		notice["severity"], notice["channel"], notice["risk_score"] = inc.Severity, inc.Channel, inc.RiskScore
		if inc.DeviceID != nil {
			notice["device_id"] = inc.DeviceID.String()
		}
	}
	s.webhooks.Emit(r.Context(), p.TenantID, webhooks.EventIncidentResolved, notice)
}

// parseEventFilter reads the event list's filters from the query string,
// answering 400 itself and returning false for a value it refuses. Shared by
// the list, the grouped page and the CSV export (gaps_p2.go), so the three
// cannot disagree about what a filter means.
//
// channel and verdict take one value or a comma-separated list ("block,warn"),
// each checked against the ingest allowlist.
func (s *Server) parseEventFilter(w http.ResponseWriter, r *http.Request) (store.EventFilter, bool) {
	filter := store.EventFilter{Limit: store.EventPageSize(queryLimit(r))}
	if raw := r.URL.Query().Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device_id")
			return filter, false
		}
		// Not a tenant escape: RLS scopes the query regardless, so an id from
		// another tenant simply matches nothing.
		filter.DeviceID = &id
	}
	if raw := r.URL.Query().Get("incident_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed incident_id")
			return filter, false
		}
		filter.IncidentID = &id
	}
	for _, tf := range []struct {
		name string
		dst  **time.Time
	}{
		{"since", &filter.Since},
		{"until", &filter.Until},
		// The keyset cursor. The client echoes back the occurred_at of the last
		// row it has, rather than an offset, so a page stays correct while new
		// events keep arriving at the head of the list.
		{"before", &filter.Before},
	} {
		raw := r.URL.Query().Get(tf.name)
		if raw == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, tf.name+" must be RFC3339")
			return filter, false
		}
		*tf.dst = &t
	}

	// Closed sets, checked against the ingest allowlists -- the same list that
	// decides what may be stored, so the filter cannot offer a channel ingest
	// rejects or miss one it accepts.
	// Not because an unknown value is dangerous -- it is a bound parameter and
	// would simply match nothing -- but because silently returning an empty list
	// for a typo is how an analyst concludes there was no USB activity.
	if raw := r.URL.Query().Get("channel"); raw != "" {
		values := splitFilterList(raw)
		for _, v := range values {
			if !ingest.KnownChannel(v) {
				writeError(w, r, http.StatusBadRequest, "unknown channel "+v)
				return filter, false
			}
		}
		if len(values) == 1 {
			filter.Channel = values[0]
		} else {
			filter.Channels = values
		}
	}
	if raw := r.URL.Query().Get("verdict"); raw != "" {
		values := splitFilterList(raw)
		for _, v := range values {
			if !ingest.KnownVerdict(v) {
				writeError(w, r, http.StatusBadRequest, "unknown verdict "+v)
				return filter, false
			}
		}
		if len(values) == 1 {
			filter.Verdict = values[0]
		} else {
			filter.Verdicts = values
		}
	}

	if raw := r.URL.Query().Get("actor"); raw != "" {
		if len(raw) > maxFilterText {
			writeError(w, r, http.StatusBadRequest, "actor is too long")
			return filter, false
		}
		// Filtering by a real name while names are shown as pseudonyms
		// would answer "is this pseudonym that person": refused rather
		// than quietly turning the filter into a lookup table.
		if s.peopleView(r).Pseudonymous() {
			writeError(w, r, http.StatusBadRequest,
				"filtering by user is not available while names are shown as pseudonyms")
			return filter, false
		}
		filter.Actor = raw
	}
	if raw := r.URL.Query().Get("path"); raw != "" {
		// Bounded because it reaches a per-row string search. A megabyte of
		// needle against a million rows is a way to make one request expensive
		// for everybody on the same database.
		if len(raw) > maxFilterText {
			writeError(w, r, http.StatusBadRequest, "path search is too long")
			return filter, false
		}
		filter.PathContains = raw
	}
	// Where it went. Same reasoning as channel and verdict: an unknown value is
	// harmless as a bound parameter and would simply match nothing, and silently
	// returning an empty list for a typo is how an analyst concludes there was
	// no activity on a channel that was busy.
	if raw := r.URL.Query().Get("destination_kind"); raw != "" {
		if !knownDestinationKind(raw) {
			writeError(w, r, http.StatusBadRequest, "unknown destination kind "+raw)
			return filter, false
		}
		filter.DestinationKind = raw
	}
	if raw := r.URL.Query().Get("destination_vid"); raw != "" {
		// Normalised through the same function the wire format and ingest use,
		// so an administrator who types the vendor id the way Windows shows it
		// -- uppercase -- finds the rows ingest stored in lowercase. Rejected
		// rather than silently emptied, because a malformed vendor id matching
		// nothing looks exactly like a vendor with no activity.
		vid := protocol.NormaliseUSBID(raw)
		if vid == "" {
			writeError(w, r, http.StatusBadRequest,
				"destination_vid must be four hexadecimal digits, for example 0781")
			return filter, false
		}
		filter.DestinationVID = vid
	}
	if raw := r.URL.Query().Get("destination_detail"); raw != "" {
		if len(raw) > maxFilterText {
			writeError(w, r, http.StatusBadRequest, "destination_detail is too long")
			return filter, false
		}
		filter.DestinationDetail = raw
	}
	if raw := r.URL.Query().Get("min_risk"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 100 {
			writeError(w, r, http.StatusBadRequest, "min_risk must be between 0 and 100")
			return filter, false
		}
		filter.MinRisk = n
	}
	return filter, true
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	filter, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}

	events, err := s.db.ListEvents(r.Context(), tenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if events == nil {
		events = []store.Event{}
	}

	// next_before is the cursor for the following page, present only when this
	// page was full. Absent means the client has reached the end, which is a
	// fact the client cannot otherwise work out without asking for one more.
	rows, err := s.eventRows(r, events)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := map[string]any{"events": rows}
	if len(events) == filter.Limit {
		body["next_before"] = events[len(events)-1].OccurredAt.Format(time.RFC3339Nano)
	}
	writeJSON(w, r, http.StatusOK, body)
}

// knownDestinationKind checks against the vocabulary the policy model owns, so
// the filter cannot offer a kind a policy cannot name or miss one it can.
func knownDestinationKind(kind string) bool {
	for _, known := range policy.DestinationKinds {
		if kind == known {
			return true
		}
	}
	return false
}

func queryLimit(r *http.Request) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		return 0 // the store applies its own default
	}
	return n
}

// maxFilterText bounds the free-text filters. They reach a per-row string
// search, and a megabyte of needle against a fleet's worth of events is a way to
// make one request expensive for every tenant sharing the database.
const maxFilterText = 200

// handleDraftBreachNotification writes a plain-text starting point for the
// regulator-facing report a severe incident may require -- see
// compliance.DraftBreachNotification for what it does and deliberately does
// not assert.
//
// Auditor-gated like the rest of this file's governance reads (the audit
// log, the Compliance Center): assembling this document is that role's
// whole purpose, the same reasoning requireAuditor's own comment states.
func (s *Server) handleDraftBreachNotification(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}

	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}

	incident, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	events, err := s.db.ListEvents(r.Context(), p.TenantID, store.EventFilter{
		IncidentID: &incidentID, Limit: 500,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	audit, err := s.db.ListAuditEntries(r.Context(), p.TenantID, store.AuditFilter{
		TargetType: "incident", TargetID: incidentID.String(), Limit: 500,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	var hostname string
	if incident.DeviceID != nil {
		hostname = s.db.DeviceHostname(r.Context(), p.TenantID, *incident.DeviceID)
	}

	generatedAt := time.Now()
	s.auditOn(r, p, "incident.breach_notification_draft", "incident", incidentID.String(), nil)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="breach-notification-draft-%s.txt"`, incidentID))
	if err := compliance.DraftBreachNotification(w, tenant, incident, hostname, events, audit, generatedAt); err != nil {
		// The header is already written, so there is no status left to send.
		s.log.Error("breach notification draft failed mid-write", "err", err)
	}
}

// splitFilterList splits a comma-separated filter value, trimming blanks and
// dropping empty and repeated entries.
func splitFilterList(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range strings.Split(raw, ",") {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
