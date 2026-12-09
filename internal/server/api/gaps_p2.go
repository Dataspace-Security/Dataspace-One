package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Incidents and events, the server side of the console's mockups (package p2):
//
//	GET  /api/v1/incidents/{id}             one incident with its timeline (G6)
//	GET  /api/v1/events/groups              folded, offset-paged events with totals (GA12)
//	GET  /api/v1/events/export.csv          the filtered events as CSV, audited (GA13)
//	POST /api/v1/events/{id}/feedback       an analyst's "Not sensitive?" (GA14)
//	DELETE /api/v1/events/{id}/feedback     withdraw one's own report
//	GET  /api/v1/event-feedback/summary     reports per detector, for Tuning
//
// Every read is scoped by RLS through the store and by the handler's tenant;
// every write is role-gated and audited through auditOn.

func (s *Server) registerGapsP2() {
	s.mux.Handle("GET /api/v1/incidents/{id}", s.authenticated(s.handleGetIncident))
	s.mux.Handle("GET /api/v1/events/groups", s.authenticated(s.handleEventGroups))
	s.mux.Handle("GET /api/v1/events/export.csv", s.authenticated(s.handleExportEvents))
	s.mux.Handle("POST /api/v1/events/{id}/feedback", s.authenticated(s.handleEventFeedback))
	s.mux.Handle("DELETE /api/v1/events/{id}/feedback", s.authenticated(s.handleWithdrawEventFeedback))
	s.mux.Handle("GET /api/v1/event-feedback/summary", s.authenticated(s.handleEventFeedbackSummary))
}

// --- GA12: the grouped, totalled event page ---------------------------------

// eventGroupRow is one line of the Events table: the newest event of a run of
// repeats (or a lone event), how many the run holds and when it spans.
type eventGroupRow struct {
	Event       eventRow                `json:"event"`
	Count       int                     `json:"count"`
	First       time.Time               `json:"first"`
	Last        time.Time               `json:"last"`
	Occurrences []store.EventOccurrence `json:"occurrences"`
	// NotSensitive is the analysts' "Not sensitive?" reports on the
	// representative event, absent when there are none.
	NotSensitive *store.EventReportState `json:"not_sensitive,omitempty"`
}

// maxGroupOffset bounds how deep an offset may reach. Far past any page a
// person reads; it keeps one request from asking the database to fold and
// skip an unbounded number of groups.
const maxGroupOffset = 100_000

// handleEventGroups is the Events page's read: the filters of /events, the
// fold of repeats (group=1, the default) or not (group=0), an offset into the
// groups and the totals over every matching event.
//
// GET /api/v1/events/groups?<event filters>&group=1&offset=0&limit=25
func (s *Server) handleEventGroups(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	filter, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("before") != "" {
		writeError(w, r, http.StatusBadRequest, "this list pages by offset; use offset, not before")
		return
	}
	fold := r.URL.Query().Get("group") != "0"
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > maxGroupOffset {
			writeError(w, r, http.StatusBadRequest, fmt.Sprintf("offset must be between 0 and %d", maxGroupOffset))
			return
		}
		offset = n
	}

	page, err := s.db.ListEventGroups(r.Context(), p.TenantID, filter, fold, offset)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reps := make([]store.Event, len(page.Groups))
	ids := make([]uuid.UUID, len(page.Groups))
	for i, g := range page.Groups {
		reps[i], ids[i] = g.Rep, g.Rep.ID
	}
	shown, err := s.eventRows(r, reps)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reports, err := s.db.EventReportsFor(r.Context(), p.TenantID, p.UserID, ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	groups := make([]eventGroupRow, len(page.Groups))
	for i, g := range page.Groups {
		occ := g.Occurrences
		if occ == nil {
			occ = []store.EventOccurrence{}
		}
		groups[i] = eventGroupRow{Event: shown[i], Count: g.Count, First: g.First, Last: g.Last, Occurrences: occ}
		if st, ok := reports[g.Rep.ID]; ok {
			st := st
			groups[i].NotSensitive = &st
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"groups":       groups,
		"total_groups": page.TotalGroups,
		"total_events": page.Counts.Events,
		"offset":       offset,
		"limit":        store.EventPageSize(filter.Limit),
		"grouped":      fold,
		"counts":       page.Counts,
	})
}

// --- GA13: the CSV export -----------------------------------------------------

// maxExportRows bounds one export. A year of a large fleet would otherwise be
// one request holding a connection for minutes; past this the file says it
// was cut, and the analyst narrows the filters.
const maxExportRows = 100_000

// handleExportEvents streams the events the filters match as CSV, newest
// first, under the same people view the list applies (pseudonyms stay
// pseudonyms). Bulk export is a governance act, so it needs triage rights or
// export rights -- every built-in role reading the console has one -- and is
// audited with the filters it used and the row count it wrote.
//
// GET /api/v1/events/export.csv?<event filters>
func (s *Server) handleExportEvents(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !set.Has(rbac.IncidentTriage) && !set.Has(rbac.ExportRead) {
		s.auditOn(r, p, "authz.denied", "permission", string(rbac.ExportRead),
			map[string]any{"permission": string(rbac.ExportRead), "route": "events.export"})
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	p.ElevationGrantID = grant
	filter, ok := s.parseEventFilter(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("before") != "" {
		writeError(w, r, http.StatusBadRequest, "the export has no cursor; narrow it with since and until")
		return
	}

	hosts := map[uuid.UUID]string{}
	if devices, err := s.db.ListDevices(r.Context(), p.TenantID); err == nil {
		for _, d := range devices {
			hosts[d.ID] = d.Hostname
		}
	}
	policies := map[uuid.UUID]string{}
	if list, err := s.db.ListPolicies(r.Context(), p.TenantID); err == nil {
		for _, pol := range list {
			policies[pol.ID] = pol.Name
		}
	}

	now := viewerNow(r)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="events-%s.csv"`, now.Format("2006-01-02-1504")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Occurred at", "Channel", "Operation", "File", "File size (bytes)",
		"Destination", "Destination detail", "Destination account", "Found", "Verdict", "Enforced",
		"Risk", "Device", "Device ID", "Person", "Label", "Policy", "Incident", "Reason given",
		"Page stamped"})

	written, err := s.db.StreamEvents(r.Context(), p.TenantID, filter, maxExportRows, func(batch []store.Event) error {
		rows, err := s.eventRows(r, batch)
		if err != nil {
			return err
		}
		for _, e := range rows {
			policy := ""
			if e.PolicyID != nil {
				policy = policies[*e.PolicyID]
				if policy == "" {
					policy = e.PolicyID.String()
				}
			}
			incident := ""
			if e.IncidentID != nil {
				incident = e.IncidentID.String()
			}
			size := ""
			if e.ObjectSize > 0 {
				size = strconv.FormatInt(e.ObjectSize, 10)
			}
			pageStamped := ""
			if e.Channel == "print" {
				pageStamped = strconv.FormatBool(e.PrintStamped)
			}
			rec := []string{e.OccurredAt.UTC().Format(time.RFC3339), e.Channel, e.Operation,
				e.ObjectPath, size, e.DestinationKind, e.DestinationDetail, e.DestinationAccount,
				matchSummary(e.Matches), e.Verdict, strconv.FormatBool(e.Enforced),
				strconv.Itoa(e.RiskScore), hosts[e.DeviceID], e.DeviceID.String(), e.ActorUser,
				e.Label, policy, incident, e.Justification, pageStamped}
			for i := range rec {
				rec[i] = csvSafe(rec[i])
			}
			if err := cw.Write(rec); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()
	})
	if err == nil && written >= maxExportRows {
		_ = cw.Write([]string{fmt.Sprintf("# cut at %d rows: narrow the filters to export the rest", maxExportRows)})
	}
	cw.Flush()
	detail := map[string]any{"rows": written, "query": exportQuery(r)}
	if err != nil {
		detail["error"] = "export stopped early"
		s.log.Error("events export failed mid-write", "err", err)
	}
	s.auditOn(r, p, "events.export", "events", "", detail)
}

// exportQuery is the filters an export used, for its audit entry. Free text
// (path, actor) is recorded by length only: the audit log is retained
// differently and does not need a second copy of a person's name.
func exportQuery(r *http.Request) map[string]any {
	out := map[string]any{}
	for k, v := range r.URL.Query() {
		if len(v) == 0 || v[0] == "" {
			continue
		}
		switch k {
		case "path", "actor", "destination_detail":
			out[k+"_chars"] = utf8.RuneCountInString(v[0])
		default:
			out[k] = v[0]
		}
	}
	return out
}

// csvSafe defuses a cell a spreadsheet would read as a formula. Paths,
// reasons and names are typed by someone other than the person opening the
// file, and "=HYPERLINK(...)" in a file name is an old trick.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// matchSummary renders an event's detector counts as "aadhaar ×412 · pan ×88".
func matchSummary(raw json.RawMessage) string {
	var m map[string]struct {
		Count int `json:"count"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return ""
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		if m[names[i]].Count != m[names[j]].Count {
			return m[names[i]].Count > m[names[j]].Count
		}
		return names[i] < names[j]
	})
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = fmt.Sprintf("%s ×%d", n, m[n].Count)
	}
	return strings.Join(parts, " · ")
}

// --- GA14: "Not sensitive?" --------------------------------------------------

type eventFeedbackRequest struct {
	NotSensitive *bool  `json:"not_sensitive"`
	Detector     string `json:"detector"`
	Note         string `json:"note"`
}

// handleEventFeedback records an analyst's report that one event's match was
// not sensitive. Triage roles only (an auditor reads and changes nothing),
// and audited. The detector must be one the event matched, or empty for an
// event that named none.
func (s *Server) handleEventFeedback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed event id")
		return
	}
	var req eventFeedbackRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.NotSensitive == nil || !*req.NotSensitive {
		writeError(w, r, http.StatusBadRequest,
			"not_sensitive must be true; withdraw a report with DELETE")
		return
	}
	note := strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(note) > 2000 {
		writeError(w, r, http.StatusBadRequest, "a note is limited to 2000 characters")
		return
	}
	at, detectors, err := s.db.EventForFeedback(r.Context(), p.TenantID, eventID)
	if errors.Is(err, store.ErrEventNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detector := strings.ToLower(strings.TrimSpace(req.Detector))
	if detector == "" && len(detectors) > 0 {
		sort.Strings(detectors)
		detector = detectors[0]
	}
	if detector != "" && !slices.Contains(detectors, detector) {
		writeError(w, r, http.StatusBadRequest, "this event did not match detector "+detector)
		return
	}
	fb, err := s.db.ReportEventNotSensitive(r.Context(), p.TenantID, eventID, at, detector, note, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The note's length only, as with incident notes: it is stored in its
	// own table, and may quote a file or a person.
	s.auditOn(r, p, "event.not_sensitive", "event", eventID.String(), map[string]any{
		"detector": detector, "note_chars": utf8.RuneCountInString(note),
	})
	writeJSON(w, r, http.StatusOK, fb)
}

// handleWithdrawEventFeedback removes the caller's own report.
func (s *Server) handleWithdrawEventFeedback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed event id")
		return
	}
	removed, err := s.db.WithdrawEventReport(r.Context(), p.TenantID, eventID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !removed {
		writeError(w, r, http.StatusNotFound, "you have not reported this event")
		return
	}
	s.auditOn(r, p, "event.not_sensitive_withdrawn", "event", eventID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"withdrawn": true})
}

// handleEventFeedbackSummary is the Tuning view's count of reports per
// detector over ?days= (default 30). Counts about detectors, readable by any
// role like the rest of Tuning.
func (s *Server) handleEventFeedbackSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 365")
			return
		}
		days = n
	}
	rows, err := s.db.EventFeedbackByDetector(r.Context(), tenantID, time.Now().Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"days": days, "detectors": rows})
}

// --- G6: one incident with its timeline ------------------------------------

// timelineItem is one entry of an incident's story. Kind says which fields
// are set:
//
//	events      a run of the incident's events (Event, Count, Until, Occurrences)
//	opened      the incident opened (PolicyVersion)
//	assigned    given to Assignee by Actor; unassigned when Assignee is empty
//	status      moved to Status by Actor
//	note        Note, written by Actor
//	tagged      Tags added (or removed, with Removed) by Actor
//	ticket      a ticket sent to Detail by Actor (OK false when it failed)
//	escalated   the person's manager (Detail) was emailed by Actor
//	sla_passed  the SLA deadline went by while it was open (SLAHours)
//	resolved    closed as Resolution by Actor
type timelineItem struct {
	Kind          string                  `json:"kind"`
	At            time.Time               `json:"at"`
	Until         *time.Time              `json:"until,omitempty"`
	Actor         string                  `json:"actor,omitempty"`
	Assignee      string                  `json:"assignee,omitempty"`
	Status        string                  `json:"status,omitempty"`
	Resolution    string                  `json:"resolution,omitempty"`
	Detail        string                  `json:"detail,omitempty"`
	OK            *bool                   `json:"ok,omitempty"`
	Tags          []string                `json:"tags,omitempty"`
	Removed       bool                    `json:"removed,omitempty"`
	Note          *store.IncidentNote     `json:"note,omitempty"`
	Event         *eventRow               `json:"event,omitempty"`
	Count         int                     `json:"count,omitempty"`
	Occurrences   []store.EventOccurrence `json:"occurrences,omitempty"`
	PolicyVersion *int                    `json:"policy_version,omitempty"`
	SLAHours      int                     `json:"sla_hours,omitempty"`
	order         int
}

// timelineGroupLimit bounds the event runs one read returns. An incident of
// ten thousand events folds to far fewer runs; past this the response says
// how many runs there were and the Raw view pages through events.
const timelineGroupLimit = 200

// handleGetIncident is the single-incident read (G6): the incident as the
// list shows it, its story -- the events folded into runs, the opening, every
// assignment, status change, tag, ticket and escalation from the audit log,
// the notes, and the SLA mark -- the factors behind its score, and the other
// incidents about the same person or device. Readable by every role, like
// the list; an id from another tenant is a 404, never a leak.
//
// GET /api/v1/incidents/{id}
func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}
	ctx := r.Context()
	inc, err := s.db.GetIncident(ctx, p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	shown, err := s.incidentRows(r, []store.Incident{inc})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	page, err := s.db.ListEventGroups(ctx, p.TenantID,
		store.EventFilter{IncidentID: &id, Limit: timelineGroupLimit}, true, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	notes, err := s.db.ListIncidentNotes(ctx, p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	audit, err := s.db.ListAuditEntries(ctx, p.TenantID, store.AuditFilter{
		TargetType: "incident", TargetID: id.String(), Limit: 500,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	emails := map[string]string{}
	if users, err := s.db.ListUsers(ctx, p.TenantID); err == nil {
		for _, u := range users {
			emails[u.ID.String()] = u.Email
		}
	}

	items, err := s.incidentStory(r, inc, page, notes, audit, emails, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The factors of the event that set the score: an incident carries the
	// highest score any of its events reached.
	var why json.RawMessage
	if top, err := s.db.ListEvents(ctx, p.TenantID, store.EventFilter{
		IncidentID: &id, MinRisk: max(inc.RiskScore, 1), Limit: 1,
	}); err == nil && len(top) == 1 && top[0].RiskScore == inc.RiskScore {
		why = truthfulFactors(top[0].RiskFactors, top[0].Enforced)
	}

	relatedIDs, samePerson, err := s.db.IncidentRelated(ctx, p.TenantID, inc, 3)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	related := []store.Incident{}
	for _, rid := range relatedIDs {
		if ri, err := s.db.GetIncident(ctx, p.TenantID, rid); err == nil {
			related = append(related, ri)
		}
	}
	relatedRows, err := s.incidentRows(r, related)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	body := map[string]any{
		"incident":           shown[0],
		"timeline":           items,
		"event_groups":       page.TotalGroups,
		"events_total":       page.Counts.Events,
		"related":            relatedRows,
		"same_person_others": samePerson,
	}
	if len(why) > 0 {
		body["why"] = why
	}
	writeJSON(w, r, http.StatusOK, body)
}

// incidentStory assembles the timeline, oldest first. Ties keep a fixed
// order (events, then the opening, then the rest) so the first run of events
// sits above "Incident opened" when both happened at the same moment.
func (s *Server) incidentStory(r *http.Request, inc store.Incident, page store.EventGroupPage,
	notes []store.IncidentNote, audit []store.AuditEntry, emails map[string]string, now time.Time) ([]timelineItem, error) {

	var items []timelineItem
	reps := make([]store.Event, len(page.Groups))
	for i, g := range page.Groups {
		reps[i] = g.Rep
	}
	shown, err := s.eventRows(r, reps)
	if err != nil {
		return nil, err
	}
	for i, g := range page.Groups {
		ev := shown[i]
		item := timelineItem{Kind: "events", At: g.First, Event: &ev, Count: g.Count,
			Occurrences: g.Occurrences, order: 0}
		if g.Count > 1 {
			last := g.Last
			item.Until = &last
		}
		items = append(items, item)
	}

	items = append(items, timelineItem{Kind: "opened", At: inc.FirstSeen,
		PolicyVersion: inc.PolicyVersion, order: 1})

	for i := range notes {
		n := notes[i]
		items = append(items, timelineItem{Kind: "note", At: n.CreatedAt, Actor: n.AuthorEmail, Note: &n, order: 3})
	}

	resolvedFromAudit := false
	for _, a := range audit {
		var d map[string]any
		_ = json.Unmarshal(a.Detail, &d)
		item := timelineItem{At: a.OccurredAt, Actor: a.ActorEmail, order: 2}
		switch a.Action {
		case "incident.assign":
			item.Kind = "assigned"
			if to, _ := d["assigned_to"].(string); to != "" {
				item.Assignee = emails[to]
				if item.Assignee == "" {
					item.Assignee = "a former member"
				}
			}
		case "incident.status":
			item.Kind = "status"
			item.Status, _ = d["status"].(string)
		case "incident.resolve":
			item.Kind = "resolved"
			item.Resolution, _ = d["resolution"].(string)
			resolvedFromAudit = true
		case "incident.tag", "incident.untag":
			item.Kind = "tagged"
			item.Removed = a.Action == "incident.untag"
			if list, ok := d["tags"].([]any); ok {
				for _, t := range list {
					if s, ok := t.(string); ok {
						item.Tags = append(item.Tags, s)
					}
				}
			}
		case "incident.ticket_created":
			item.Kind = "ticket"
			item.Detail, _ = d["destination"].(string)
			if ok, isBool := d["ok"].(bool); isBool {
				item.OK = &ok
			}
		case "incident.escalate":
			item.Kind = "escalated"
			item.Detail, _ = d["manager"].(string)
		default:
			continue
		}
		items = append(items, item)
	}
	// An incident resolved before its resolve was audited (or by a path that
	// wrote no entry) still shows when and by whom, from its own columns.
	if !resolvedFromAudit && !store.IncidentOpen(inc.Status) && inc.ResolvedAt != nil {
		res := ""
		if inc.Resolution != nil {
			res = *inc.Resolution
		}
		items = append(items, timelineItem{Kind: "resolved", At: *inc.ResolvedAt,
			Actor: inc.ResolvedEmail, Resolution: res, order: 2})
	}

	if inc.SLADueAt != nil && inc.SLADueAt.Before(now) &&
		(store.IncidentOpen(inc.Status) || (inc.ResolvedAt != nil && inc.ResolvedAt.After(*inc.SLADueAt))) {
		hours := int(inc.SLADueAt.Sub(inc.FirstSeen).Round(time.Hour) / time.Hour)
		items = append(items, timelineItem{Kind: "sla_passed", At: *inc.SLADueAt, SLAHours: hours, order: 4})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].At.Equal(items[j].At) {
			return items[i].At.Before(items[j].At)
		}
		return items[i].order < items[j].order
	})
	if items == nil {
		items = []timelineItem{}
	}
	return items, nil
}

// truthfulFactors rewords a stored "operation was blocked" factor as "would
// have been blocked" on an event the device did not enforce. Events scored
// before the scorer knew about Monitor mode (RA8) carry the old words; the
// points stand, only the claim that the copy was stopped is corrected.
func truthfulFactors(raw json.RawMessage, enforced bool) json.RawMessage {
	if enforced || len(raw) == 0 || !strings.Contains(string(raw), "operation was blocked") {
		return raw
	}
	var factors []map[string]any
	if json.Unmarshal(raw, &factors) != nil {
		return raw
	}
	for _, f := range factors {
		if f["name"] == "enforcement" && f["reason"] == "operation was blocked" {
			f["reason"] = "would have been blocked"
		}
	}
	out, err := json.Marshal(factors)
	if err != nil {
		return raw
	}
	return out
}

// viewerNow is the time an export's file is named by: now in the viewer's
// own time zone when the console sends it (?tz=Asia/Kolkata, the browser's
// IANA zone), else UTC. A browser saves a download under the
// Content-Disposition name even when the link carries its own, so the
// server has to name the file by the day and hour the person exported it
// on, not the server's UTC ones.
func viewerNow(r *http.Request) time.Time {
	now := time.Now().UTC()
	if tz := strings.TrimSpace(r.URL.Query().Get("tz")); tz != "" && len(tz) <= 64 {
		if loc, err := time.LoadLocation(tz); err == nil {
			return now.In(loc)
		}
	}
	return now
}
