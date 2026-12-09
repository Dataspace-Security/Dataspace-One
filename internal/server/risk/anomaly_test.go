package risk

import (
	"strings"
	"testing"
)

func TestDetectAnomalyAgainstThePersonsOwnBaseline(t *testing.T) {
	steady := []float64{10, 12, 9, 11, 10, 10, 13, 8, 10, 11, 9, 10, 12, 10}
	cases := []struct {
		name  string
		in    AnomalyInput
		fired bool
	}{
		{"usual day", AnomalyInput{Today: 14, Prior: steady, Multiplier: 3, MinValue: 20}, false},
		{"three times usual", AnomalyInput{Today: 31, Prior: steady, Multiplier: 3, MinValue: 20}, true},
		{"big for them but under the floor", AnomalyInput{Today: 15, Prior: []float64{1, 1}, Multiplier: 3, MinValue: 20}, false},
		// A person who never prints is not flagged for a handful of pages...
		{"new habit, small", AnomalyInput{Today: 5, Multiplier: 3, MinValue: 20}, false},
		// ...only for a lot of them.
		{"new habit, large", AnomalyInput{Today: 40, Multiplier: 3, MinValue: 20}, true},
		{"quiet days count as zero", AnomalyInput{Today: 25, Prior: []float64{30, 30}, Multiplier: 3, MinValue: 20}, true},
	}
	for _, c := range cases {
		got := DetectAnomaly(c.in)
		if got.Fired != c.fired {
			t.Errorf("%s: fired = %v (baseline %v)", c.name, got.Fired, got.Baseline)
		}
		if got.Fired && !strings.Contains(got.Reason, "indicator to review") {
			t.Errorf("%s: reason %q does not say it is an indicator", c.name, got.Reason)
		}
	}
	if m := Median(steady, BaselineDays); m != 10 {
		t.Errorf("median = %v", m)
	}
}

func TestRepeatOffenderFactorRaisesTheScoreOnlyAtTheThreshold(t *testing.T) {
	base := Input{Label: "RESTRICTED", Channel: "usb"}
	plain := Score(base)

	under := base
	under.RepeatIncidents, under.RepeatThreshold, under.RepeatWindowDays = 2, 3, 30
	if Score(under).Score != plain.Score {
		t.Fatal("under the threshold changed the score")
	}
	over := under
	over.RepeatIncidents = 3
	got := Score(over)
	if got.Score != plain.Score+10 {
		t.Fatalf("score = %d, want %d", got.Score, plain.Score+10)
	}
	var found bool
	for _, f := range got.Factors {
		if f.Name == "repeat_offender" {
			found = strings.Contains(f.Reason, "to review")
		}
	}
	if !found {
		t.Fatalf("factors = %+v", got.Factors)
	}
	// Not loaded (no threshold): nothing.
	unloaded := base
	unloaded.RepeatIncidents = 50
	if Score(unloaded).Score != plain.Score {
		t.Fatal("an unloaded threshold scored")
	}
}
