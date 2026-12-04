package slahours_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/slahours"
)

func TestTheDefaultWindowsMatchTheOldFixedHours(t *testing.T) {
	d := slahours.Default()
	if d.Duration("high") != 4*time.Hour || d.Duration("medium") != 24*time.Hour || d.Duration("low") != 5*24*time.Hour {
		t.Fatalf("defaults = %+v", d)
	}
	if d.Duration("critical") != 2*time.Hour { // half of Default High (4h)
		t.Fatalf("critical = %v, want 2h (must not fall through to medium)", d.Duration("critical"))
	}
}

func TestAWindowOutsideOneTo720HoursIsRefused(t *testing.T) {
	if _, err := slahours.Clean(slahours.Hours{High: 0, Medium: 24, Low: 120}); err == nil {
		t.Fatal("zero hours was accepted")
	}
	if _, err := slahours.Clean(slahours.Hours{High: 4, Medium: 24, Low: 721}); err == nil {
		t.Fatal("721 hours was accepted")
	}
	got, err := slahours.Clean(slahours.Hours{High: 8, Medium: 8, Low: 8})
	if err != nil || got.High != 8 {
		t.Fatalf("equal windows = %+v err %v", got, err)
	}
}
