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
		DevicesLive: 12, DevicesInEnforce: 12, // the whole live fleet in Enforce: no scaling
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
		DevicesLive: 3, DevicesInEnforce: 3, PatchState: PatchMeasured, PatchCompliant: 3, PatchTotal: 3})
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
		DevicesLive: 14, DevicesInEnforce: 14,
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

// O1 (round 4): a policy only enforces where a device is set to Enforce, so
// the part is the policies' share times the live devices' share.
func TestPoliciesEnforcingIsScaledByTheDevicesInEnforceMode(t *testing.T) {
	// The seed: 4 of 4 policies in the Enforce stage, all 14 devices in Monitor.
	f := factor(Compute(Input{PoliciesEnforcing: 4, PoliciesEnabled: 4, DevicesLive: 14, DevicesInEnforce: 0}), KeyPolicies)
	if f.Points != 0 || f.Percent == nil || *f.Percent != 0 || !f.Measured {
		t.Errorf("every device in Monitor = %+v, want 0 points, 0%%, measured", f)
	}
	if f.Numerator != 4 || f.Denominator != 4 || f.DevicesEnforcing == nil || *f.DevicesEnforcing != 0 ||
		f.DevicesLive == nil || *f.DevicesLive != 14 {
		t.Errorf("figures = %+v, want 4 of 4 policies and 0 of 14 devices", f)
	}
	if want := "4 of 4 switched-on policies are set to Enforce, scaled by the 0 of 14 devices checking in that are set to Enforce mode."; f.Detail != want {
		t.Errorf("detail = %q, want %q", f.Detail, want)
	}

	// Half the policies on half the fleet is a quarter of the part.
	f = factor(Compute(Input{PoliciesEnforcing: 2, PoliciesEnabled: 4, DevicesLive: 10, DevicesInEnforce: 5}), KeyPolicies)
	if f.Points != 6 || *f.Percent != 25 { // 25 x 0.25 = 6.25
		t.Errorf("half x half = %d points, %d%%, want 6 and 25%%", f.Points, *f.Percent)
	}

	// Every policy on every live device is the full part.
	f = factor(Compute(Input{PoliciesEnforcing: 3, PoliciesEnabled: 3, DevicesLive: 7, DevicesInEnforce: 7}), KeyPolicies)
	if f.Points != 25 || *f.Percent != 100 {
		t.Errorf("all on all = %+v, want 25 points", f)
	}

	// No device checking in: nothing is enforced anywhere, and it says so.
	f = factor(Compute(Input{PoliciesEnforcing: 2, PoliciesEnabled: 2}), KeyPolicies)
	if f.Points != 0 || !f.Measured || f.Detail != "2 of 2 switched-on policies are set to Enforce, but no device is checking in, so none is enforced anywhere." {
		t.Errorf("no live device = %+v", f)
	}

	// Bad input never scores above the part.
	f = factor(Compute(Input{PoliciesEnforcing: 9, PoliciesEnabled: 3, DevicesLive: 2, DevicesInEnforce: 5}), KeyPolicies)
	if f.Points != 25 {
		t.Errorf("clamped = %d, want 25", f.Points)
	}
}

func TestThePoliciesQuickWinNamesWhatHoldsItDown(t *testing.T) {
	win := func(in Input) string {
		in.DevicesProtected, in.DevicesFleet = 1, 1
		in.PatchState = PatchNotInPlan
		for _, w := range Compute(in).QuickWins {
			if w.Key == KeyPolicies {
				return w.Action
			}
		}
		return ""
	}
	cases := []struct {
		in   Input
		want string
	}{
		{Input{PoliciesEnforcing: 4, PoliciesEnabled: 4, DevicesLive: 14}, "Set the devices checking in to Enforce mode"},
		{Input{PoliciesEnforcing: 1, PoliciesEnabled: 4, DevicesLive: 14, DevicesInEnforce: 14}, "Move policies from Simulate or Notify to Enforce"},
		{Input{PoliciesEnforcing: 1, PoliciesEnabled: 4, DevicesLive: 14, DevicesInEnforce: 3}, "Move policies to Enforce and set devices to Enforce mode"},
		{Input{PoliciesEnforcing: 4, PoliciesEnabled: 4}, "Get devices checking in, set to Enforce mode"},
	}
	for _, c := range cases {
		if got := win(c.in); got != c.want {
			t.Errorf("%+v: action %q, want %q", c.in, got, c.want)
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
