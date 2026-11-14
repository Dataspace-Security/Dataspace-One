package ingest

// Internal test: workingHoursFrom is unexported, and the conversion from a
// stored row is half of what makes this signal correct.

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func ist(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skipf("no tzdata on this machine: %v", err)
	}
	return loc
}

func TestTheWorkingWeekIsJudgedInTheTenantsOwnTimezone(t *testing.T) {
	loc := ist(t)
	hours := DefaultWorkingHours()

	// 11:00 IST on a Tuesday is the middle of the working day -- and 05:30 UTC,
	// which is outside a naive UTC nine-to-five. A tenant in Mumbai must not
	// have every ordinary morning scored as off-hours.
	during := time.Date(2026, 9, 8, 11, 0, 0, 0, loc)
	if hours.IsOutside(during) {
		t.Errorf("%s was judged outside working hours", during)
	}

	// The same instant expressed in UTC has to give the same answer. It is one
	// moment; the zone it is written in is not a fact about the event.
	if hours.IsOutside(during.UTC()) {
		t.Error("the same instant in UTC was judged differently; the comparison is " +
			"reading the clock of whatever zone it was handed")
	}
}

func TestNightAndWeekendAreOutside(t *testing.T) {
	loc := ist(t)
	hours := DefaultWorkingHours()

	cases := []struct {
		why string
		at  time.Time
	}{
		{"03:00 on a Tuesday", time.Date(2026, 9, 8, 3, 0, 0, 0, loc)},
		{"22:00 on a Tuesday", time.Date(2026, 9, 8, 22, 0, 0, 0, loc)},
		{"11:00 on a Saturday", time.Date(2026, 9, 12, 11, 0, 0, 0, loc)},
		{"11:00 on a Sunday", time.Date(2026, 9, 13, 11, 0, 0, 0, loc)},
	}
	for _, c := range cases {
		if !hours.IsOutside(c.at) {
			t.Errorf("%s was judged inside working hours", c.why)
		}
	}
}

// The boundaries themselves, because an off-by-one here silently mislabels an
// hour of every working day.
func TestTheBoundariesAreHalfOpen(t *testing.T) {
	loc := ist(t)
	hours := DefaultWorkingHours()

	if hours.IsOutside(time.Date(2026, 9, 8, 9, 0, 0, 0, loc)) {
		t.Error("09:00 sharp was judged outside; the start of the day is inside it")
	}
	if !hours.IsOutside(time.Date(2026, 9, 8, 19, 0, 0, 0, loc)) {
		t.Error("19:00 sharp was judged inside; the end of the day is not part of it")
	}
	if hours.IsOutside(time.Date(2026, 9, 8, 18, 59, 0, 0, loc)) {
		t.Error("18:59 was judged outside")
	}
}

// A tenant row that did not load must not silently add five points to every
// event and drift the whole queue a band upward, because nothing about that
// would look wrong in the console.
func TestAnUnconfiguredTenantIsNeverOffHours(t *testing.T) {
	var zero WorkingHours
	for _, at := range []time.Time{
		time.Date(2026, 9, 8, 3, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 13, 23, 30, 0, 0, time.UTC),
	} {
		if zero.IsOutside(at) {
			t.Errorf("a zero-valued working week reported %s as off-hours; every event "+
				"in the deployment would gain points for nothing", at)
		}
	}
}

func TestAnUnknownTimezoneFallsBackRatherThanFailing(t *testing.T) {
	got := workingHoursFrom(store.TenantWorkingHours{
		StartMinute: 540, EndMinute: 1140, Days: 0b0011111,
		Timezone: "Mars/Olympus_Mons",
	})
	if got.Location == nil {
		t.Fatal("no location was chosen; IsOutside would have to guess")
	}
	// The hours still apply, just in UTC. An ingest path that rejected events
	// because a container was built without tzdata would be far worse.
	if got.StartMinute != 540 || got.Days != 0b0011111 {
		t.Errorf("the rest of the configuration was discarded: %+v", got)
	}
}

// A tenant that works Saturdays -- common enough in Indian banking -- must be
// able to say so, and it must take effect.
func TestAConfiguredWeekIsHonoured(t *testing.T) {
	loc := ist(t)
	six := workingHoursFrom(store.TenantWorkingHours{
		StartMinute: 10 * 60, EndMinute: 14 * 60,
		Days: 0b0111111, Timezone: "Asia/Kolkata",
	})

	saturdayNoon := time.Date(2026, 9, 12, 12, 0, 0, 0, loc)
	if six.IsOutside(saturdayNoon) {
		t.Error("a tenant that configured a six-day week still had Saturday scored as off-hours")
	}
	if !six.IsOutside(time.Date(2026, 9, 12, 15, 0, 0, 0, loc)) {
		t.Error("15:00 was judged inside a working day that ends at 14:00")
	}
	if !DefaultWorkingHours().IsOutside(saturdayNoon) {
		t.Error("the default five-day week counted Saturday as a working day")
	}
}
