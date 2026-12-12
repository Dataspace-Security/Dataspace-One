package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/activity"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The full activity log in the console (docs/design/ACTIVITY_LOG.md): daily
// counts per channel, from Postgres, for every deployment; and the records
// themselves, read from the activity archive, where the deployment keeps one
// (-activity-archive).

// WithActivity wires the activity archive reader. Without it the records
// route answers enabled=false and the console explains why there is
// nothing to list.
func (s *Server) WithActivity(r *activity.Reader) { s.activityReader = r }

// maxActivityDays bounds the daily-counts window.
const maxActivityDays = 400

func activitySince(r *http.Request) (time.Time, bool) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxActivityDays {
			return time.Time{}, false
		}
		days = n
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	return today.AddDate(0, 0, -(days - 1)), true
}

// handleDeviceActivityDaily: GET /api/v1/devices/{id}/activity/daily?days=N.
// What the device's agent evaluated per day and channel, and how much of it
// became events.
func (s *Server) handleDeviceActivityDaily(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	since, ok := activitySince(r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "days must be between 1 and 400")
		return
	}
	rows, err := s.db.DeviceActivityDays(r.Context(), tenantID, deviceID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.DeviceActivityDay{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"days": rows, "since": since.Format("2006-01-02"), "archive": s.activityReader != nil,
	})
}

// handleActivityDaily: GET /api/v1/activity/daily?days=N. The same, summed
// over the workspace's devices.
func (s *Server) handleActivityDaily(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	since, ok := activitySince(r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "days must be between 1 and 400")
		return
	}
	rows, err := s.db.TenantActivityDays(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.DeviceActivityDay{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"days": rows, "since": since.Format("2006-01-02"), "archive": s.activityReader != nil,
	})
}

// activityGuard admits the roles that review activity: those that triage
// incidents (owner, admin, analyst) and those that read exports (auditor).
// Everyone else gets the usual audited 403.
func (s *Server) activityGuard(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, false
	}
	if set.Has(rbac.IncidentTriage) {
		return p, true
	}
	return s.require(w, r, rbac.ExportRead)
}

// handleActivity: GET /api/v1/activity?day=YYYY-MM-DD&device_id=&channel=
// &verdict=&show=flagged|clean&q=&offset=&limit=. One UTC day of activity
// records, newest first, for one device or the whole workspace. Users and
// paths are shown the way the caller sees them in the event list.
func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	p, ok := s.activityGuard(w, r)
	if !ok {
		return
	}
	if s.activityReader == nil {
		s.activityFromEvents(w, r, p)
		return
	}
	v := r.URL.Query()
	q := activity.Query{Channel: v.Get("channel"), Verdict: v.Get("verdict"), Show: v.Get("show"), Search: v.Get("q")}
	var rangeOK bool
	q.Day, q.To, rangeOK = activityRange(w, r)
	ok = rangeOK
	if !ok {
		return
	}
	if id := v.Get("device_id"); id != "" {
		d, err := uuid.Parse(id)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		q.Device = d
	}
	for name, dst := range map[string]*int{"offset": &q.Offset, "limit": &q.Limit} {
		if s := v.Get(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				writeError(w, r, http.StatusBadRequest, name+" must be a non-negative number")
				return
			}
			*dst = n
		}
	}
	page, err := s.activityReader.Query(r.Context(), p.TenantID, q)
	if errors.Is(err, activity.ErrBadQuery) {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	for i := range page.Records {
		rec := &page.Records[i]
		var hidden bool
		rec.Actor.User, hidden = view.User(rec.Actor.User, false)
		if hidden {
			rec.Actor.SID = ""
		}
		rec.Object.Path = view.Path(rec.Object.Path, false)
		rec.Destination.Path = view.Path(rec.Destination.Path, false)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"enabled": true, "day": q.Day.Format("2006-01-02"), "from": q.Day.Format("2006-01-02"),
		"to": lastDay(q).Format("2006-01-02"), "records": page.Records,
		"total": page.Total, "next_offset": page.NextOffset, "truncated": page.Truncated,
	})
}

func lastDay(q activity.Query) time.Time {
	if q.To.IsZero() {
		return q.Day
	}
	return q.To
}

// activityRange reads the days a request asks for: ?day=, or ?from= and ?to=
// (inclusive, YYYY-MM-DD). With none it is today. A bad value answers 400.
func activityRange(w http.ResponseWriter, r *http.Request) (from, to time.Time, ok bool) {
	v := r.URL.Query()
	parse := func(name string) (time.Time, bool, bool) {
		s := v.Get(name)
		if s == "" {
			return time.Time{}, false, true
		}
		d, err := time.Parse("2006-01-02", s)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, name+" must be YYYY-MM-DD")
			return time.Time{}, false, false
		}
		return d, true, true
	}
	day, hasDay, good := parse("day")
	if !good {
		return time.Time{}, time.Time{}, false
	}
	f, hasFrom, good := parse("from")
	if !good {
		return time.Time{}, time.Time{}, false
	}
	t, hasTo, good := parse("to")
	if !good {
		return time.Time{}, time.Time{}, false
	}
	switch {
	case hasFrom || hasTo:
		if !hasFrom {
			f = t
		}
		if !hasTo {
			t = f
		}
		if t.Before(f) {
			writeError(w, r, http.StatusBadRequest, "to must not be before from")
			return time.Time{}, time.Time{}, false
		}
		if t.Sub(f) >= activity.MaxRangeDays*24*time.Hour {
			writeError(w, r, http.StatusBadRequest, "a range is at most "+strconv.Itoa(activity.MaxRangeDays)+" days")
			return time.Time{}, time.Time{}, false
		}
		return f, t, true
	case hasDay:
		return day, time.Time{}, true
	}
	return time.Now().UTC().Truncate(24 * time.Hour), time.Time{}, true
}

// maxEventFallback bounds how many events the no-archive view reads.
const maxEventFallback = 2000

// activityFromEvents answers /api/v1/activity on a deployment with no
// activity archive: the operations that became events, in the same record
// shape, so the page lists real records instead of nothing. Everything the
// agents checked and let through is only in the archive, so "enabled" stays
// false and the console says so; "source" is "events".
func (s *Server) activityFromEvents(w http.ResponseWriter, r *http.Request, p tenancy.Principal) {
	empty := map[string]any{"enabled": false, "source": "events", "records": []protocol.Activity{}, "total": 0}
	from, to, ok := activityRange(w, r)
	if !ok {
		return
	}
	if to.IsZero() {
		to = from
	}
	v := r.URL.Query()
	if v.Get("show") == activity.ShowClean {
		writeJSON(w, r, http.StatusOK, empty)
		return
	}
	since := from
	until := to.AddDate(0, 0, 1)
	f := store.EventFilter{Since: &since, Until: &until, Channel: v.Get("channel"), Verdict: v.Get("verdict"), PathContains: v.Get("q"), Limit: 500}
	if id := v.Get("device_id"); id != "" {
		d, err := uuid.Parse(id)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		f.DeviceID = &d
	}
	if len(f.PathContains) > maxFilterText {
		writeError(w, r, http.StatusBadRequest, "q is too long")
		return
	}
	var events []store.Event
	truncated := false
	for len(events) < maxEventFallback {
		page, err := s.db.ListEvents(r.Context(), p.TenantID, f)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		events = append(events, page...)
		if len(page) < f.Limit {
			break
		}
		last := page[len(page)-1].OccurredAt
		f.Before = &last
		if len(events) >= maxEventFallback {
			truncated = true
		}
	}
	recs := make([]protocol.Activity, 0, len(events))
	for _, e := range events {
		recs = append(recs, eventAsActivity(e))
	}
	view := s.peopleView(r)
	for i := range recs {
		rec := &recs[i]
		var hidden bool
		rec.Actor.User, hidden = view.User(rec.Actor.User, false)
		if hidden {
			rec.Actor.SID = ""
		}
		rec.Object.Path = view.Path(rec.Object.Path, false)
		rec.Destination.Path = view.Path(rec.Destination.Path, false)
	}
	offset, limit := 0, 100
	for name, dst := range map[string]*int{"offset": &offset, "limit": &limit} {
		if s := v.Get(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				writeError(w, r, http.StatusBadRequest, name+" must be a non-negative number")
				return
			}
			*dst = n
		}
	}
	if limit == 0 || limit > activity.MaxLimit {
		limit = activity.DefaultLimit
	}
	body := map[string]any{
		"enabled": false, "source": "events", "from": from.Format("2006-01-02"), "to": to.Format("2006-01-02"),
		"total": len(recs), "truncated": truncated, "records": []protocol.Activity{},
	}
	if offset < len(recs) {
		end := min(offset+limit, len(recs))
		body["records"] = recs[offset:end]
		if end < len(recs) {
			body["next_offset"] = end
		}
	}
	writeJSON(w, r, http.StatusOK, body)
}

// eventAsActivity shows an event as an activity record: what the event kept
// of the operation, with the event's own id as the link back.
func eventAsActivity(e store.Event) protocol.Activity {
	a := protocol.Activity{
		Schema: 1, ActivityID: e.EventID, DeviceID: e.DeviceID.String(), OccurredAt: e.OccurredAt,
		Channel: e.Channel, Operation: e.Operation, Label: e.Label, Inspected: true,
		Verdict: e.Verdict, Applied: e.Enforced, EventID: e.EventID,
		Actor:       protocol.Actor{User: e.ActorUser},
		Object:      protocol.Object{Path: e.ObjectPath, Size: e.ObjectSize},
		Destination: protocol.Destination{Kind: e.DestinationKind, Path: e.DestinationDetail, Account: e.DestinationAccount},
	}
	if a.ActivityID == "" {
		a.ActivityID = e.ID.String()
		a.EventID = e.ID.String()
	}
	_ = json.Unmarshal(e.Matches, &a.Detectors)
	return a
}
