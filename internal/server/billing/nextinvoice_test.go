package billing

import (
	"testing"
	"time"
)

func TestForecastNextInvoice(t *testing.T) {
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	starter := "starter"

	got, err := ForecastNextInvoice(State{Plan: "team", Cycle: CycleMonthly, PeriodEndsAt: &end}, 10, CustomPrices{})
	if err != nil || got == nil {
		t.Fatalf("renewal = %v, %v", got, err)
	}
	want, _ := MonthlyTotal("team", CycleMonthly, 10)
	if got.AmountPaise != want || !got.At.Equal(end) || !got.PeriodEnd.Equal(end.AddDate(0, 1, 0)) || got.Plan != "team" {
		t.Errorf("renewal = %+v, want %d at %v", got, want, end)
	}

	yearly, _ := ForecastNextInvoice(State{Plan: "team", Cycle: CycleYearly, PeriodEndsAt: &end}, 10, CustomPrices{})
	perYear, _ := MonthlyTotal("team", CycleYearly, 10)
	if yearly == nil || yearly.AmountPaise != perYear*12 {
		t.Errorf("yearly = %+v, want %d", yearly, perYear*12)
	}

	// A scheduled downgrade is invoiced at the lower plan.
	lower, _ := MonthlyTotal("starter", CycleMonthly, 10)
	switched, _ := ForecastNextInvoice(State{Plan: "team", Cycle: CycleMonthly, PendingPlan: &starter, PeriodEndsAt: &end}, 10, CustomPrices{})
	if switched == nil || switched.Plan != "starter" || switched.AmountPaise != lower {
		t.Errorf("downgrade = %+v", switched)
	}

	for name, s := range map[string]State{
		"cancel at period end": {Plan: "team", Cycle: CycleMonthly, PeriodEndsAt: &end, CancelAtPeriodEnd: true},
		"trial":                {Plan: PlanTrial, Cycle: CycleMonthly, PeriodEndsAt: &end},
		"no period":            {Plan: "team", Cycle: CycleMonthly},
		"contract price":       {Plan: "enterprise", Cycle: CycleYearly, PeriodEndsAt: &end},
	} {
		if got, err := ForecastNextInvoice(s, 10, CustomPrices{}); got != nil || err != nil {
			t.Errorf("%s = %+v, %v; want none", name, got, err)
		}
	}
}
