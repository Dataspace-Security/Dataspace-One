package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// workingHoursRequest is the settings body. Pointers so that omitting a
// field leaves it alone -- the same reason retentionRequest's fields are
// pointers: a console form that only edits the timezone must not silently
// reset the days or hours to whatever it last read.
type workingHoursRequest struct {
	StartMinute *int    `json:"start_minute"`
	EndMinute   *int    `json:"end_minute"`
	Days        *int    `json:"days"`
	Timezone    *string `json:"timezone"`
}

// workingHoursResponse is store.TenantWorkingHours with the field names the
// request body uses. store.TenantWorkingHours carries none of its own --
// it is read by ingest, not serialised, everywhere else it is used -- so a
// console response built from it directly would read PascalCase against a
// request body that reads snake_case for the same four fields.
type workingHoursResponse struct {
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
	Days        int    `json:"days"`
	Timezone    string `json:"timezone"`
}

func workingHoursJSON(w store.TenantWorkingHours) workingHoursResponse {
	return workingHoursResponse{
		StartMinute: w.StartMinute, EndMinute: w.EndMinute, Days: w.Days, Timezone: w.Timezone,
	}
}

// handleGetWorkingHours returns the tenant's working week.
//
// Not admin-gated. This is what the risk scorer's off-hours factor is
// evaluated against -- risk.Input.OffHours in internal/server/risk/score.go
// -- so an analyst triaging a queue and an auditor asking why a score reads
// the way it does both need to see it, not just whoever can change it.
func (s *Server) handleGetWorkingHours(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	hours, err := s.db.WorkingHours(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, workingHoursJSON(hours))
}

// handleSetWorkingHours changes the working week.
//
// Admin-only and audited. This is a tenant-wide setting that changes how
// every future event is scored -- not a per-analyst preference.
//
// The shape checks below duplicate what SetWorkingHours itself enforces.
// That is deliberate, not an oversight: SetWorkingHours's checks are the
// invariant a row in this table must never violate, whoever writes it: a
// start at or after the end would make every hour of every day count as
// outside, quietly adding points to every event in the deployment. This
// handler's copy exists so a caller who got the shape wrong sees 400, not
// 500 -- SetWorkingHours' own error, past this point, can only mean the
// database rejected a well-formed write.
func (s *Server) handleSetWorkingHours(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req workingHoursRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}

	// Start from what is stored, so a partial body is a partial change.
	current, err := s.db.WorkingHours(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	before := current

	if req.StartMinute != nil {
		current.StartMinute = *req.StartMinute
	}
	if req.EndMinute != nil {
		current.EndMinute = *req.EndMinute
	}
	if req.Days != nil {
		current.Days = *req.Days
	}
	if req.Timezone != nil {
		current.Timezone = *req.Timezone
	}

	if current.StartMinute < 0 || current.EndMinute > 1440 || current.StartMinute >= current.EndMinute {
		writeError(w, r, http.StatusBadRequest, "working hours must start before they end")
		return
	}
	if current.Days < 0 || current.Days > 127 {
		writeError(w, r, http.StatusBadRequest, "days is a 7-bit mask, bit 0 Monday through bit 6 Sunday")
		return
	}
	// A week with no working day is not "off": it makes every hour of every
	// day off-hours, so every event from then on is scored as out-of-hours
	// activity.
	if current.Days == 0 {
		writeError(w, r, http.StatusBadRequest, "choose at least one working day")
		return
	}
	if _, err := time.LoadLocation(current.Timezone); err != nil {
		writeError(w, r, http.StatusBadRequest, "unknown timezone")
		return
	}

	if err := s.db.SetWorkingHours(r.Context(), p.TenantID, current); err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "working_hours.configure", "tenant", p.TenantID.String(), map[string]any{
		"start_minute": map[string]int{"from": before.StartMinute, "to": current.StartMinute},
		"end_minute":   map[string]int{"from": before.EndMinute, "to": current.EndMinute},
		"days":         map[string]int{"from": before.Days, "to": current.Days},
		"timezone":     map[string]string{"from": before.Timezone, "to": current.Timezone},
	})

	writeJSON(w, r, http.StatusOK, workingHoursJSON(current))
}
