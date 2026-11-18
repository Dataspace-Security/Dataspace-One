package billing

import (
	"testing"
	"time"
)

func TestTrialActiveNeedsALiveTrialWithAnEnd(t *testing.T) {
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		plan string
		ends *time.Time
		want bool
	}{
		{"live trial", PlanTrial, &future, true},
		{"ended trial", PlanTrial, &past, false},
		{"no end recorded", PlanTrial, nil, false},
		{"paid plan with a stale date", PlanTeam, &future, false},
	} {
		if got := TrialActive(tc.plan, tc.ends, now); got != tc.want {
			t.Errorf("%s: TrialActive = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTrialAllowedAddsEveryPaidFeatureAndKeepsWhatWasHeld(t *testing.T) {
	got := TrialAllowed(ProductPatcher, nil)
	for _, f := range PaidFeatures(ProductPatcher) {
		found := false
		for _, g := range got {
			found = found || g == string(f)
		}
		if !found {
			t.Errorf("TrialAllowed missing %q", f)
		}
	}
	held := TrialAllowed(ProductDLP, []string{"siem", "siem"})
	n := 0
	for _, g := range held {
		if g == "siem" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("siem appears %d times, want once", n)
	}
}
