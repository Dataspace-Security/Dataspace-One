package posture

import "testing"

func factor(r Result, key string) Factor {
	for _, f := range r.Factors {
		if f.Key == key {
			return f
		}
	}
	return Factor{}
}

func TestFourEqualPartsOf25AddUpToTheScore(t *testing.T) {
	r := Compute(Input{
		DevicesProtected: 9, DevicesFleet: 14, // 16.07 -> 16
		PoliciesEnforcing: 2, PoliciesEnabled: 4, // 12.5 -> 13
		IncidentsOpen: 6, IncidentsLate: 4, // 8.33 -> 8
		PatchState: PatchMeasured, PatchCompliant: 12, PatchTotal: 14, // 21.4 -> 21
	})
	if len(r.Factors) != 4 || r.Max != 100 {
		t.Fatalf("factors %d, max %d", len(r.Factors), r.Max)
	}
	sum := 0
	for _, f := range r.Factors {
		if f.Max != 25 {
			t.Errorf("%s max = %d, want 25", f.Key, f.Max)
		}
		sum += f.Points
	}
	if r.Score != sum || r.Score != 16+13+8+21 {
		t.Errorf("score = %d, parts sum to %d, want 58", r.Score, sum)
	}
	if p := factor(r, KeyDevices).Percent; p == nil || *p != 64 {
		t.Errorf("devices percent = %v, want 64", p)
	}
}

func TestEverythingHeldIsAHundred(t *testing.T) {
	r := Compute(Input{DevicesProtected: 3, DevicesFleet: 3, PoliciesEnforcing: 2, PoliciesEnabled: 2,
		PatchState: PatchMeasured, PatchCompliant: 3, PatchTotal: 3})
	if r.Score != 100 || len(r.QuickWins) != 0 {
		t.Errorf("score %d, quick wins %v; want 100 and none", r.Score, r.QuickWins)
	}
	if Band(r.Score) != "well protected" {
		t.Errorf("band = %q", Band(r.Score))
	}
}

func TestNoOpenIncidentIsAFullPart(t *testing.T) {
	f := factor(Compute(Input{}), KeySLA)
	if f.Points != 25 || !f.Measured || f.Percent == nil || *f.Percent != 100 {
		t.Errorf("sla with nothing open = %+v, want 25 points, measured, 100%%", f)
	}
}

func TestAPartWithNothingToMeasureEarnsZeroAndSaysWhy(t *testing.T) {
	r := Compute(Input{PatchState: PatchNotInPlan})
	for _, key := range []string{KeyDevices, KeyPolicies, KeyPatches} {
		f := factor(r, key)
		if f.Points != 0 || f.Measured || f.Percent != nil || f.Detail == "" {
			t.Errorf("%s = %+v, want 0 points, unmeasured, with a reason", key, f)
		}
	}
	if r.Score != 25 {
		t.Errorf("score = %d, want 25 (the SLA part only)", r.Score)
	}
	for _, state := range []string{PatchNoCatalogue, PatchNoDevices, PatchNotAvailable} {
		if f := factor(Compute(Input{PatchState: state}), KeyPatches); f.Points != 0 || f.Measured {
			t.Errorf("patch %s = %+v, want 0 and unmeasured", state, f)
		}
	}
}

func TestQuickWinsAreTheLowestScoringPartsTheWorkspaceCanRaise(t *testing.T) {
	r := Compute(Input{
		DevicesProtected: 9, DevicesFleet: 14, // 16
		PoliciesEnforcing: 0, PoliciesEnabled: 4, // 0
		IncidentsOpen: 6, IncidentsLate: 4, // 8
		PatchState: PatchNotInPlan, // 0, but not the workspace's to raise
	})
	if len(r.QuickWins) != 2 {
		t.Fatalf("quick wins = %+v, want 2", r.QuickWins)
	}
	if r.QuickWins[0].Key != KeyPolicies || r.QuickWins[0].Gain != 25 {
		t.Errorf("first = %+v, want policies +25", r.QuickWins[0])
	}
	if r.QuickWins[1].Key != KeySLA || r.QuickWins[1].Gain != 17 {
		t.Errorf("second = %+v, want sla +17", r.QuickWins[1])
	}
	for _, w := range r.QuickWins {
		if w.Key == KeyPatches || w.Action == "" {
			t.Errorf("quick win %+v: patches not in the plan is not a quick win; every win has an action", w)
		}
	}
}

func TestBands(t *testing.T) {
	for score, want := range map[int]string{100: "well protected", 85: "well protected", 84: "mostly protected",
		60: "mostly protected", 59: "partly protected", 35: "partly protected", 34: "exposed", 0: "exposed"} {
		if got := Band(score); got != want {
			t.Errorf("Band(%d) = %q, want %q", score, got, want)
		}
	}
}
