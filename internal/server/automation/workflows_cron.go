package automation

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Cron is a five-field schedule (minute, hour, day of month, month, day of
// week) read in one time zone. Written here rather than taken from a
// library because the module has none and the grammar is small:
//
//   - every value
//     5        one value
//     1-5      a range
//     */15     every 15th value from the field's start
//     1-30/10  every 10th value in a range
//     a,b,c    any of those
//
// Months and weekdays also take three-letter English names (jan, mon); a
// weekday of 7 is Sunday like 0. When both day fields are restricted a day
// matches if either does, as Vixie cron has always done. @hourly, @daily,
// @weekly, @monthly and @yearly are accepted as their usual expansions.
//
// # Time zones and daylight saving
//
// The fields are wall-clock times in the schedule's zone, loaded with
// time.LoadLocation. Two days a year the wall clock is not a plain count of
// minutes, and the schedule says what happens:
//
//   - Spring forward: a wall time inside the gap (02:30 when clocks jump from
//     02:00 to 03:00) never happens. A slot there fires at the first real
//     minute after the gap, once, so a daily 02:30 job still runs that day.
//   - Fall back: a wall time inside the overlap (01:30 when clocks go from
//     02:00 back to 01:00) happens twice. The slot's key is the wall time, so
//     the second 01:30 finds the run the first one made and does nothing.
type Cron struct {
	Expr     string
	TimeZone string

	loc                      *time.Location
	min, hour, dom, mon, dow uint64
	domRestrict, dowRestrict bool
}

// cronField is one field's range and names.
type cronField struct {
	name     string
	min, max int
	names    map[string]int
}

var (
	cronMinute = cronField{name: "minute", min: 0, max: 59}
	cronHour   = cronField{name: "hour", min: 0, max: 23}
	cronDOM    = cronField{name: "day of month", min: 1, max: 31}
	cronMonth  = cronField{name: "month", min: 1, max: 12, names: map[string]int{
		"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
		"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}}
	cronDOW = cronField{name: "day of week", min: 0, max: 7, names: map[string]int{
		"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}}
)

var cronMacros = map[string]string{
	"@hourly":   "0 * * * *",
	"@daily":    "0 0 * * *",
	"@midnight": "0 0 * * *",
	"@weekly":   "0 0 * * 0",
	"@monthly":  "0 0 1 * *",
	"@yearly":   "0 0 1 1 *",
	"@annually": "0 0 1 1 *",
}

// ParseCron reads an expression in a zone. An empty zone is UTC.
func ParseCron(expr, tz string) (Cron, error) {
	expr = strings.TrimSpace(expr)
	tz = strings.TrimSpace(tz)
	if tz == "" {
		tz = "UTC"
	}
	if len(expr) > 200 {
		return Cron{}, errors.New("the schedule is longer than 200 characters")
	}
	if strings.EqualFold(tz, "local") {
		// The server's own zone is not something a tenant chose.
		return Cron{}, errors.New("name a time zone such as Europe/London; Local is not allowed")
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Cron{}, fmt.Errorf("unknown time zone %q", tz)
	}
	body := expr
	if m, ok := cronMacros[strings.ToLower(expr)]; ok {
		body = m
	}
	parts := strings.Fields(body)
	if len(parts) != 5 {
		return Cron{}, fmt.Errorf("a schedule has five fields (minute hour day-of-month month day-of-week); %q has %d", expr, len(parts))
	}
	c := Cron{Expr: expr, TimeZone: tz, loc: loc}
	fields := []struct {
		f   cronField
		dst *uint64
	}{{cronMinute, &c.min}, {cronHour, &c.hour}, {cronDOM, &c.dom}, {cronMonth, &c.mon}, {cronDOW, &c.dow}}
	for i, fd := range fields {
		bits, err := parseCronField(parts[i], fd.f)
		if err != nil {
			return Cron{}, err
		}
		*fd.dst = bits
	}
	if c.dow&(1<<7) != 0 {
		c.dow |= 1 // 7 is Sunday
		c.dow &^= 1 << 7
	}
	c.domRestrict = parts[2] != "*" && !strings.HasPrefix(parts[2], "*/")
	c.dowRestrict = parts[4] != "*" && !strings.HasPrefix(parts[4], "*/")
	return c, nil
}

func parseCronField(s string, f cronField) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("the %s field is empty", f.name)
	}
	var bits uint64
	for _, item := range strings.Split(s, ",") {
		step := 1
		if i := strings.IndexByte(item, '/'); i >= 0 {
			n, err := strconv.Atoi(item[i+1:])
			if err != nil || n < 1 || n > f.max+1 {
				return 0, fmt.Errorf("the %s field has a bad step in %q", f.name, item)
			}
			step = n
			item = item[:i]
		}
		lo, hi := f.min, f.max
		switch {
		case item == "*":
			if f.name == cronDOW.name {
				hi = 6 // */2 over weekdays means Sun, Tue, Thu, Sat -- not Sun twice
			}
		case strings.Contains(item, "-"):
			a, b, _ := strings.Cut(item, "-")
			var err error
			if lo, err = cronValue(a, f); err != nil {
				return 0, err
			}
			if hi, err = cronValue(b, f); err != nil {
				return 0, err
			}
			if lo > hi {
				return 0, fmt.Errorf("the %s range %q runs backwards", f.name, item)
			}
		default:
			v, err := cronValue(item, f)
			if err != nil {
				return 0, err
			}
			lo = v
			if step == 1 {
				hi = v
			}
			// "5/15" is every 15th from 5 to the end of the field.
		}
		for v := lo; v <= hi; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, nil
}

func cronValue(s string, f cronField) (int, error) {
	if v, ok := f.names[strings.ToLower(s)]; ok {
		return v, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < f.min || v > f.max {
		return 0, fmt.Errorf("the %s field takes %d-%d; %q is not one", f.name, f.min, f.max, s)
	}
	return v, nil
}

// Location is the schedule's zone.
func (c Cron) Location() *time.Location {
	if c.loc == nil {
		return time.UTC
	}
	return c.loc
}

// matchWall reports whether a wall-clock time (its fields read as given,
// whatever its zone) is in the schedule.
func (c Cron) matchWall(w time.Time) bool {
	if c.min&(1<<uint(w.Minute())) == 0 || c.hour&(1<<uint(w.Hour())) == 0 ||
		c.mon&(1<<uint(w.Month())) == 0 {
		return false
	}
	domOK := c.dom&(1<<uint(w.Day())) != 0
	dowOK := c.dow&(1<<uint(w.Weekday())) != 0
	if c.domRestrict && c.dowRestrict {
		return domOK || dowOK
	}
	return domOK && dowOK
}

// Matches reports whether the schedule fires in the minute holding t (read
// in the schedule's zone). Gap minutes are not reported here; use Slots.
func (c Cron) Matches(t time.Time) bool {
	return c.matchWall(t.In(c.Location()))
}

// Slot is one firing of a schedule: its key, the wall time it names, and
// the real instant it fires.
type Slot struct {
	Key string
	At  time.Time
}

// wallOf is t's wall clock as a UTC time with the same fields, so wall
// times can be subtracted across a change of offset.
func wallOf(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
}

// maxSlotWindow bounds Slots: the loop asks about the last few minutes, and
// nothing should ever ask about more than a day.
const maxSlotWindow = 24 * time.Hour

// Slots lists the slots that fire in the real-time window (from, to], in
// order, one per wall time (see the type's comment for the two daylight
// saving days).
func (c Cron) Slots(from, to time.Time) []Slot {
	loc := c.Location()
	start := from.Truncate(time.Minute).Add(time.Minute)
	if to.Sub(start) > maxSlotWindow {
		start = to.Add(-maxSlotWindow).Truncate(time.Minute)
	}
	var out []Slot
	seen := map[string]bool{}
	add := func(wall time.Time, at time.Time) {
		key := wall.Format("2006-01-02T15:04") + " " + c.TimeZone
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Slot{Key: key, At: at})
	}
	for m := start; !m.After(to); m = m.Add(time.Minute) {
		w := wallOf(m.In(loc))
		prev := wallOf(m.Add(-time.Minute).In(loc))
		// The clocks jumped forward between the previous minute and this
		// one: the wall minutes in between never happened. Each that is in
		// the schedule fires now.
		if gap := w.Sub(prev); gap > time.Minute && gap <= 3*time.Hour {
			for sw := prev.Add(time.Minute); sw.Before(w); sw = sw.Add(time.Minute) {
				if c.matchWall(sw) {
					add(sw, m)
				}
			}
		}
		if c.matchWall(w) {
			add(w, m)
		}
	}
	return out
}

// Next is the first slot strictly after t, or the zero time when none falls
// in the next 366 days (30 February).
func (c Cron) Next(t time.Time) time.Time {
	end := t.Add(366 * 24 * time.Hour)
	for from := t; from.Before(end); from = from.Add(maxSlotWindow) {
		to := from.Add(maxSlotWindow)
		if s := c.Slots(from, to); len(s) > 0 {
			return s[0].At
		}
	}
	return time.Time{}
}
