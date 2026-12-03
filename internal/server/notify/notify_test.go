package notify

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The pure parts: the quiet-hours window and the weekly schedule. The
// database-backed fan-out is proven in service_test.go.

func TestASecretMatchNoticeIsListedAndDoesNotDefaultToEmail(t *testing.T) {
	def, ok := Lookup(string(IncidentSecretMatch))
	if !ok || def.DefaultEmail || def.Label != "Secret-shaped match" {
		t.Fatalf("definition = %+v ok %v", def, ok)
	}
}

func at(tz string, y int, m time.Month, d, hh, mm int) time.Time {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		panic(err)
	}
	return time.Date(y, m, d, hh, mm, 0, 0, loc)
}

func TestQuietWindowOvernight(t *testing.T) {
	// 22:00 until 07:30 in Kolkata -- the common case and the one with the
	// day boundary in it.
	q := store.QuietHours{Enabled: true, FromMinute: 22 * 60, ToMinute: 7*60 + 30, Timezone: "Asia/Kolkata"}

	cases := []struct {
		name   string
		now    time.Time
		inside bool
		until  time.Time
	}{
		{"late evening, inside, ends tomorrow morning", at("Asia/Kolkata", 2026, 10, 1, 23, 15), true, at("Asia/Kolkata", 2026, 10, 2, 7, 30)},
		{"early morning, inside, ends this morning", at("Asia/Kolkata", 2026, 10, 2, 3, 0), true, at("Asia/Kolkata", 2026, 10, 2, 7, 30)},
		{"exactly at the start, inside", at("Asia/Kolkata", 2026, 10, 1, 22, 0), true, at("Asia/Kolkata", 2026, 10, 2, 7, 30)},
		{"exactly at the end, outside", at("Asia/Kolkata", 2026, 10, 2, 7, 30), false, time.Time{}},
		{"midday, outside", at("Asia/Kolkata", 2026, 10, 1, 12, 0), false, time.Time{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inside, until := QuietWindow(q, c.now)
			if inside != c.inside {
				t.Fatalf("inside = %v, want %v", inside, c.inside)
			}
			if inside && !until.Equal(c.until) {
				t.Fatalf("until = %s, want %s", until, c.until)
			}
		})
	}
}

func TestQuietWindowSameDay(t *testing.T) {
	q := store.QuietHours{Enabled: true, FromMinute: 13 * 60, ToMinute: 14 * 60, Timezone: "Europe/Berlin"}
	if inside, until := QuietWindow(q, at("Europe/Berlin", 2026, 10, 1, 13, 30)); !inside || !until.Equal(at("Europe/Berlin", 2026, 10, 1, 14, 0)) {
		t.Fatalf("13:30 in a 13:00-14:00 window: inside=%v until=%s", inside, until)
	}
	if inside, _ := QuietWindow(q, at("Europe/Berlin", 2026, 10, 1, 14, 30)); inside {
		t.Fatal("14:30 is outside a 13:00-14:00 window")
	}
}

func TestQuietWindowIsReadInThePersonsTimezone(t *testing.T) {
	// 23:00 in Kolkata is 17:30 UTC. A UTC-only reading would call that
	// daytime.
	q := store.QuietHours{Enabled: true, FromMinute: 22 * 60, ToMinute: 7 * 60, Timezone: "Asia/Kolkata"}
	utc := time.Date(2026, 10, 1, 17, 30, 0, 0, time.UTC)
	if inside, _ := QuietWindow(q, utc); !inside {
		t.Fatal("17:30 UTC is 23:00 IST and inside the window")
	}
}

func TestQuietWindowDisabledOrEmptyNeverMatches(t *testing.T) {
	off := store.QuietHours{Enabled: false, FromMinute: 0, ToMinute: 1439, Timezone: "UTC"}
	if inside, _ := QuietWindow(off, time.Now()); inside {
		t.Fatal("a disabled window must never be inside")
	}
	empty := store.QuietHours{Enabled: true, FromMinute: 600, ToMinute: 600, Timezone: "UTC"}
	if inside, _ := QuietWindow(empty, time.Now()); inside {
		t.Fatal("a window with from == to is empty")
	}
}

func TestQuietWindowUnknownTimezoneDelaysNothingUnexpected(t *testing.T) {
	// An unknown zone reads as UTC rather than erroring: a typo should not
	// make every email wait, nor should it panic.
	q := store.QuietHours{Enabled: true, FromMinute: 22 * 60, ToMinute: 7 * 60, Timezone: "Mars/Olympus"}
	inside, _ := QuietWindow(q, time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	if inside {
		t.Fatal("noon UTC is outside 22:00-07:00")
	}
}

func TestWeeklyDue(t *testing.T) {
	tz := "Asia/Kolkata"
	// Thursday 1 Oct 2026: this week's Monday is 28 Sep.
	due, ok := WeeklyDue(tz, at(tz, 2026, 10, 1, 10, 0))
	if !ok || !due.Equal(at(tz, 2026, 9, 28, 8, 0)) {
		t.Fatalf("Thursday: due=%s ok=%v, want Mon 28 Sep 08:00 IST", due, ok)
	}
	// Monday 07:59: not yet.
	if _, ok := WeeklyDue(tz, at(tz, 2026, 9, 28, 7, 59)); ok {
		t.Fatal("Monday 07:59 is before the summary is due")
	}
	// Monday 08:00 on the dot: due.
	due, ok = WeeklyDue(tz, at(tz, 2026, 9, 28, 8, 0))
	if !ok || !due.Equal(at(tz, 2026, 9, 28, 8, 0)) {
		t.Fatalf("Monday 08:00: due=%s ok=%v", due, ok)
	}
	// Sunday night still belongs to the week that started on the 28th.
	due, ok = WeeklyDue(tz, at(tz, 2026, 10, 4, 23, 0))
	if !ok || !due.Equal(at(tz, 2026, 9, 28, 8, 0)) {
		t.Fatalf("Sunday: due=%s ok=%v", due, ok)
	}
}

func TestEffectivePreferenceAppliesDefaultsAndTheLockedRule(t *testing.T) {
	high, _ := Lookup(string(IncidentHigh))
	assigned, _ := Lookup(string(IncidentAssigned))

	nothingSaved := store.NotificationRecipient{}
	if p := effectivePreference(high, nothingSaved); p.Email || p.Timing != TimingHourly {
		t.Fatalf("high default = %+v, want email off, hourly", p)
	}

	savedOff := store.NotificationRecipient{HasPreference: true,
		Preference: store.NotificationPreference{Email: false, Timing: TimingDaily}}
	if p := effectivePreference(assigned, savedOff); !p.Email || p.Timing != TimingInstant {
		t.Fatalf("a locked kind ignores a saved 'off': %+v", p)
	}
}

func TestRiskBandAndDescribeSubject(t *testing.T) {
	for score, want := range map[int]string{95: "Critical", 81: "Critical", 80: "High", 61: "High", 60: "Medium", 31: "Medium", 30: "Low", 0: "Low"} {
		if got := RiskBand(score); got != want {
			t.Errorf("RiskBand(%d) = %s, want %s", score, got, want)
		}
	}
	if got := DescribeSubject("priya@acme.in", "usb", "LT-0142"); got != "priya@acme.in on the USB channel from LT-0142" {
		t.Errorf("DescribeSubject = %q", got)
	}
	// The console's channel names, never the stored code.
	if got := DescribeSubject("qa@acme.in", "browser_upload", ""); got != "qa@acme.in on the browser upload channel" {
		t.Errorf("DescribeSubject(browser_upload) = %q", got)
	}
	if got := DescribeSubject("qa@acme.in", "ai_prompt", ""); got != "qa@acme.in on the AI prompt channel" {
		t.Errorf("DescribeSubject(ai_prompt) = %q", got)
	}
	if got := DescribeSubject("", "", ""); got != "An unnamed user" {
		t.Errorf("DescribeSubject(empty) = %q", got)
	}
}
