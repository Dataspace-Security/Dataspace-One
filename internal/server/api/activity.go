package api

import (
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
		writeJSON(w, r, http.StatusOK, map[string]any{"enabled": false, "records": []protocol.Activity{}})
		return
	}
	v := r.URL.Query()
	q := activity.Query{Channel: v.Get("channel"), Verdict: v.Get("verdict"), Show: v.Get("show"), Search: v.Get("q")}
	day := v.Get("day")
	if day == "" {
		q.Day = time.Now().UTC().Truncate(24 * time.Hour)
	} else {
		d, err := time.Parse("2006-01-02", day)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "day must be YYYY-MM-DD")
			return
		}
		q.Day = d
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
		"enabled": true, "day": q.Day.Format("2006-01-02"), "records": page.Records,
		"total": page.Total, "next_offset": page.NextOffset, "truncated": page.Truncated,
	})
}
