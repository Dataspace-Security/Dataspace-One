package billing

import (
	"testing"
	"time"
)

// The period-end rule, without a database. The sweep is a loop around this.

var (
	periodEnd = time.Date(2026, time.October, 31, 0, 0, 0, 0, time.UTC)
	dayBefore = periodEnd.Add(-24 * time.Hour)
	dayAfter  = periodEnd.Add(24 * time.Hour)
)

func str(s string) *string { return &s }

func TestTransitionDoesNothingBeforePeriodEnd(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleMonthly, PendingPlan: str(PlanStarter), PeriodEndsAt: &periodEnd, CancelAtPeriodEnd: true}
	got, outcome := Transition(s, dayBefore)
	if outcome != OutcomeNone {
		t.Fatalf("outcome %s before period end, want none", outcome)
	}
	if got.Plan != PlanTeam || got.PendingPlan == nil || !got.CancelAtPeriodEnd || !got.PeriodEndsAt.Equal(periodEnd) {
		t.Errorf("state changed before period end: %+v", got)
	}
}

func TestTransitionLeavesATrialAlone(t *testing.T) {
	s := State{Plan: PlanTrial, Cycle: CycleMonthly}
	if _, outcome := Transition(s, dayAfter); outcome != OutcomeNone {
		t.Errorf("a trial with no period moved: %s", outcome)
	}
}

func TestTransitionRenewsWhenNothingIsPending(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleMonthly, PeriodEndsAt: &periodEnd}
	got, outcome := Transition(s, dayAfter)
	if outcome != OutcomeRenewed {
		t.Fatalf("outcome %s, want renewed", outcome)
	}
	// Rolled from the boundary, not from now: the sweep ran a day late and
	// the tenant does not get that day for free. (31 Oct plus a month is
	// 1 Dec under time.AddDate's normalisation, and that is accepted: the
	// alternative, clamping to the 30th, would shorten every later period
	// by a day.)
	want := periodEnd.AddDate(0, 1, 0)
	if got.Plan != PlanTeam || !got.PeriodEndsAt.Equal(want) {
		t.Errorf("renewed to %+v, want team until %s", got, want)
	}
}

func TestTransitionRollsAYearlyPeriodByAYear(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleYearly, PeriodEndsAt: &periodEnd}
	got, _ := Transition(s, periodEnd) // exactly at the boundary counts
	want := periodEnd.AddDate(1, 0, 0)
	if !got.PeriodEndsAt.Equal(want) {
		t.Errorf("yearly period rolled to %s, want %s", got.PeriodEndsAt, want)
	}
}

func TestTransitionAppliesThePendingPlanAtPeriodEnd(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleMonthly, PendingPlan: str(PlanStarter), PeriodEndsAt: &periodEnd}
	got, outcome := Transition(s, dayAfter)
	if outcome != OutcomeSwitched {
		t.Fatalf("outcome %s, want switched", outcome)
	}
	if got.Plan != PlanStarter || got.PendingPlan != nil {
		t.Errorf("pending plan not applied: %+v", got)
	}
	if got.PeriodEndsAt == nil || !got.PeriodEndsAt.After(periodEnd) {
		t.Errorf("no new period after the switch: %+v", got)
	}
}

func TestTransitionCancelsAndWinsOverAPendingPlan(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleYearly, PendingPlan: str(PlanStarter), PeriodEndsAt: &periodEnd, CancelAtPeriodEnd: true}
	got, outcome := Transition(s, dayAfter)
	if outcome != OutcomeCancelled {
		t.Fatalf("outcome %s, want cancelled", outcome)
	}
	if got.Plan != PlanCancelled || got.PendingPlan != nil || got.PeriodEndsAt != nil || got.CancelAtPeriodEnd {
		t.Errorf("cancellation left state %+v", got)
	}
	// Applying it again moves nothing: a cancelled workspace has no period.
	if _, again := Transition(got, dayAfter.Add(48*time.Hour)); again != OutcomeNone {
		t.Errorf("a cancelled workspace transitioned again: %s", again)
	}
}

func TestTransitionTreatsAPendingPlanEqualToTheCurrentAsARenewal(t *testing.T) {
	s := State{Plan: PlanTeam, Cycle: CycleMonthly, PendingPlan: str(PlanTeam), PeriodEndsAt: &periodEnd}
	got, outcome := Transition(s, dayAfter)
	if outcome != OutcomeRenewed || got.PendingPlan != nil {
		t.Errorf("got %s with pending %v, want renewed with nothing pending", outcome, got.PendingPlan)
	}
}
