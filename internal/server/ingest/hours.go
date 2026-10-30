package ingest

import (
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// WorkingHours is a tenant's ordinary working week.
//
// It exists so that risk.Input.OffHours can be set at all. That field has been
// declared since the scorer was written and nothing ever filled it, because the
// server had no notion of what an ordinary hour was for any given customer --
// so the factor was documented, weighted, and unreachable.
//
// "Outside working hours" is a weak signal on its own and a useful one in
// combination: a restricted file going to a USB stick at 03:00 on a Sunday is
// not the same event as the identical copy at 11:00 on a Tuesday, and an
// analyst triaging a queue wants that difference visible.
type WorkingHours struct {
	// StartMinute and EndMinute are minutes from midnight in Location.
	StartMinute int
	EndMinute   int
	// Days is a bitmask, bit 0 Monday through bit 6 Sunday.
	Days int
	// Location is the tenant's own zone. Nil means UTC.
	Location *time.Location
}

// DefaultWorkingHours is 09:00-19:00, Monday to Friday, India time.
//
// A default rather than a requirement: the target market is Indian banks and
// NBFCs, and a tenant that never configures this should still get a meaningful
// answer instead of every event being scored as off-hours or none of them.
func DefaultWorkingHours() WorkingHours {
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		// A container without tzdata. Falling back to UTC is wrong by five and a
		// half hours, which is better than refusing to score.
		loc = time.UTC
	}
	return WorkingHours{StartMinute: 9 * 60, EndMinute: 19 * 60, Days: 0b0011111, Location: loc}
}

// IsOutside reports whether t falls outside the working week.
//
// A zero-valued WorkingHours reports everything as inside rather than outside.
// The failure mode matters: a tenant whose configuration did not load must not
// have every event silently gain five points and drift a band upward, because
// nothing about that would look wrong in the console.
func (w WorkingHours) IsOutside(t time.Time) bool {
	if w.Days == 0 || w.EndMinute <= w.StartMinute {
		return false
	}

	loc := w.Location
	if loc == nil {
		loc = time.UTC
	}
	local := t.In(loc)

	// time.Weekday is Sunday=0; the mask is Monday=0, which is how a working
	// week is actually written down.
	day := (int(local.Weekday()) + 6) % 7
	if w.Days&(1<<day) == 0 {
		return true
	}

	minute := local.Hour()*60 + local.Minute()
	return minute < w.StartMinute || minute >= w.EndMinute
}

// workingHoursFrom converts a stored tenant row.
//
// An unknown timezone name falls back to UTC rather than failing. A container
// built without tzdata is the usual cause, and the right response is a slightly
// wrong off-hours signal rather than an ingest path that rejects events.
func workingHoursFrom(w store.TenantWorkingHours) WorkingHours {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil || w.Timezone == "" {
		loc = time.UTC
	}
	return WorkingHours{
		StartMinute: w.StartMinute,
		EndMinute:   w.EndMinute,
		Days:        w.Days,
		Location:    loc,
	}
}
