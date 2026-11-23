package store

import (
	"testing"
	"time"
)

func TestRolloutWindowAllows(t *testing.T) {
	ist, _ := time.LoadLocation("Asia/Kolkata")
	w := RolloutWindow{Enabled: true, StartMinute: 600, EndMinute: 960, Days: 0b0011111, Timezone: "Asia/Kolkata"}

	// Monday 2026-11-23 11:00 IST: inside.
	if ok, _, _ := w.Allows(time.Date(2026, 11, 23, 11, 0, 0, 0, ist)); !ok {
		t.Error("Monday 11:00 is inside a weekday 10:00-16:00 window")
	}
	// Monday 16:00: the end is exclusive; next opening is Tuesday 10:00.
	ok, reason, next := w.Allows(time.Date(2026, 11, 23, 16, 0, 0, 0, ist))
	if ok || reason == "" || !next.Equal(time.Date(2026, 11, 24, 10, 0, 0, 0, ist)) {
		t.Errorf("Monday 16:00: ok=%v reason=%q next=%v, want closed until Tuesday 10:00", ok, reason, next)
	}
	// Saturday 12:00: closed until Monday 10:00.
	_, _, next = w.Allows(time.Date(2026, 11, 28, 12, 0, 0, 0, ist))
	if !next.Equal(time.Date(2026, 11, 30, 10, 0, 0, 0, ist)) {
		t.Errorf("Saturday: next = %v, want Monday 10:00", next)
	}
	// Monday 08:00: opens later the same day.
	_, _, next = w.Allows(time.Date(2026, 11, 23, 8, 0, 0, 0, ist))
	if !next.Equal(time.Date(2026, 11, 23, 10, 0, 0, 0, ist)) {
		t.Errorf("Monday 08:00: next = %v, want 10:00 that day", next)
	}

	// No window: always allowed.
	if ok, _, _ := (RolloutWindow{}).Allows(time.Date(2026, 11, 28, 3, 0, 0, 0, ist)); !ok {
		t.Error("a disabled window blocked promotion")
	}

	// A freeze wins over an open window, and ends at its date -- or at the
	// window's next opening after it.
	until := time.Date(2026, 11, 25, 0, 0, 0, 0, ist)
	w.FreezeUntil, w.FreezeReason = &until, "quarter-end close"
	ok, reason, next = w.Allows(time.Date(2026, 11, 23, 11, 0, 0, 0, ist))
	if ok || reason != "promotion is frozen: quarter-end close" || !next.Equal(time.Date(2026, 11, 25, 10, 0, 0, 0, ist)) {
		t.Errorf("frozen: ok=%v reason=%q next=%v", ok, reason, next)
	}
	if ok, _, _ := w.Allows(time.Date(2026, 11, 25, 11, 0, 0, 0, ist)); !ok {
		t.Error("the freeze did not end at its date")
	}
}

func TestRolloutWindowValidate(t *testing.T) {
	good := DefaultRolloutWindow()
	if err := good.Validate(); err != nil {
		t.Fatalf("default window invalid: %v", err)
	}
	for name, w := range map[string]RolloutWindow{
		"inverted": {StartMinute: 900, EndMinute: 600, Days: 1, Timezone: "UTC"},
		"no days":  {StartMinute: 600, EndMinute: 900, Days: 0, Timezone: "UTC"},
		"bad zone": {StartMinute: 600, EndMinute: 900, Days: 1, Timezone: "Mars/Olympus"},
	} {
		if err := w.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
