package billing

import "testing"

func ptr(s string) *string { return &s }

func TestEffectivePlan(t *testing.T) {
	cases := []struct {
		plan    string
		pending *string
		want    string
	}{
		// A trial is a trial of something: sign-up's choice, Team when none
		// was recorded (the trial the board advertises).
		{PlanTrial, ptr(PlanStarter), PlanStarter},
		{PlanTrial, ptr(PlanEnterprise), PlanEnterprise},
		{PlanTrial, nil, PlanTeam},
		{PlanTrial, ptr("nonsense"), PlanTeam},
		// A paid plan is itself; a scheduled downgrade waits for period end.
		{PlanTeam, ptr(PlanStarter), PlanTeam},
		{PlanStarter, nil, PlanStarter},
		{PlanCancelled, nil, PlanCancelled},
		{"", nil, ""},
	}
	for _, tc := range cases {
		if got := EffectivePlan(tc.plan, tc.pending); got != tc.want {
			t.Errorf("EffectivePlan(%q, %v) = %q, want %q", tc.plan, tc.pending, got, tc.want)
		}
	}
}

func TestAllowsFollowsTheBoard(t *testing.T) {
	team := []Feature{FeatureAIPrompt, FeatureEDM, FeatureSIEM, FeatureTicketing, FeatureSSO}
	for _, f := range team {
		if Allows(PlanStarter, f) {
			t.Errorf("Starter allows %s; the board lists it on Team", f)
		}
		if !Allows(PlanTeam, f) || !Allows(PlanEnterprise, f) {
			t.Errorf("%s must be on Team and Enterprise", f)
		}
		if RequiredPlan(f).Key != PlanTeam {
			t.Errorf("RequiredPlan(%s) = %s, want Team", f, RequiredPlan(f).Key)
		}
	}
	// Cancelled is not a plan that pays for anything.
	if Allows(PlanCancelled, FeatureSIEM) {
		t.Error("a cancelled workspace keeps SIEM delivery")
	}
	// An unknown plan string -- a typo in the column -- must not unlock
	// anything, the same rule Rank applies to upgrades.
	if Allows("platinum", FeatureEDM) || Allows("", FeatureEDM) {
		t.Error("an unknown plan unlocked EDM")
	}
}

func TestRetentionCapOnlyShortensStarter(t *testing.T) {
	if got := RetentionCapDays(PlanStarter); got != 30 {
		t.Errorf("Starter cap = %d, want 30", got)
	}
	// Team and Enterprise promise at least a year and seven years; the
	// shipped default (400 days) already meets Team's, and nothing here may
	// shorten what a paying customer keeps.
	for _, p := range []string{PlanTeam, PlanEnterprise, PlanCancelled, PlanTrial, ""} {
		if got := RetentionCapDays(p); got != 0 {
			t.Errorf("RetentionCapDays(%q) = %d, want 0 (no cap)", p, got)
		}
	}
	if got := CappedRetentionDays(PlanStarter, 400); got != 30 {
		t.Errorf("Starter with 400 configured keeps %d days, want 30", got)
	}
	if got := CappedRetentionDays(PlanStarter, 14); got != 14 {
		t.Errorf("Starter with 14 configured keeps %d days, want 14", got)
	}
	if got := CappedRetentionDays(PlanTeam, 400); got != 400 {
		t.Errorf("Team with 400 configured keeps %d days, want 400", got)
	}
}
