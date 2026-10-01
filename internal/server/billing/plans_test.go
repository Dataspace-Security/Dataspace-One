package billing

import (
	"errors"
	"testing"
)

// The catalogue is data and the arithmetic over it is pure. These pin the
// numbers on the Billing board, so a price edit is a deliberate change to a
// test and not a surprise on an invoice.

func TestMonthlyTotalMatchesTheBoard(t *testing.T) {
	for _, tc := range []struct {
		plan, cycle string
		seats       int
		want        int64
	}{
		{PlanStarter, CycleMonthly, 1, 60_00},
		{PlanStarter, CycleYearly, 1, 50_00},
		{PlanTeam, CycleMonthly, 1, 110_00},
		{PlanTeam, CycleYearly, 1, 92_00},
		// The board's headline: Acme India, 150 seats on Team, billed yearly.
		{PlanTeam, CycleYearly, 150, 13_800_00},
		{PlanTeam, CycleMonthly, 0, 0},
	} {
		got, err := MonthlyTotal(tc.plan, tc.cycle, tc.seats)
		if err != nil {
			t.Errorf("MonthlyTotal(%s, %s, %d): %v", tc.plan, tc.cycle, tc.seats, err)
			continue
		}
		if got != tc.want {
			t.Errorf("MonthlyTotal(%s, %s, %d) = %d, want %d", tc.plan, tc.cycle, tc.seats, got, tc.want)
		}
	}
}

func TestMonthlyTotalRefusesWhatItCannotPrice(t *testing.T) {
	if _, err := MonthlyTotal(PlanEnterprise, CycleYearly, 10); !errors.Is(err, ErrCustomPlan) {
		t.Errorf("enterprise priced as %v, want ErrCustomPlan", err)
	}
	if _, err := MonthlyTotal("gold", CycleYearly, 10); !errors.Is(err, ErrUnknownPlan) {
		t.Errorf("unknown plan gave %v, want ErrUnknownPlan", err)
	}
	if _, err := MonthlyTotal(PlanTeam, "weekly", 10); !errors.Is(err, ErrUnknownCycle) {
		t.Errorf("unknown cycle gave %v, want ErrUnknownCycle", err)
	}
	if _, err := MonthlyTotal(PlanTeam, CycleMonthly, -1); err == nil {
		t.Error("negative seats were priced")
	}
	// Trial is a state of the tenant, not a row of the catalogue: nothing on
	// a trial is priced.
	if _, err := MonthlyTotal(PlanTrial, CycleMonthly, 10); !errors.Is(err, ErrUnknownPlan) {
		t.Errorf("trial priced as %v, want ErrUnknownPlan", err)
	}
}

func TestClassifyOrdersPlansByRank(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     Change
	}{
		{PlanTrial, PlanStarter, ChangeUpgrade},
		{PlanTrial, PlanTeam, ChangeUpgrade},
		{PlanStarter, PlanTeam, ChangeUpgrade},
		{PlanTeam, PlanEnterprise, ChangeUpgrade},
		{PlanTeam, PlanStarter, ChangeDowngrade},
		{PlanEnterprise, PlanTeam, ChangeDowngrade},
		{PlanTeam, PlanTeam, ChangeSame},
		{PlanCancelled, PlanStarter, ChangeUpgrade},
		// An unknown plan ranks at the bottom: moving to one can never be
		// an upgrade that applies immediately.
		{PlanTeam, "gold", ChangeDowngrade},
	} {
		if got := Classify(tc.from, tc.to); got != tc.want {
			t.Errorf("Classify(%s -> %s) = %s, want %s", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestNearCapIsTenSeatsCountingOverCap(t *testing.T) {
	for _, tc := range []struct {
		limit, used int
		left        int
		near        bool
	}{
		{150, 142, 8, true},
		{150, 140, 10, true},
		{150, 139, 11, false},
		{25, 1, 24, false},
		{25, 25, 0, true},
		{25, 30, 0, true},
	} {
		if got := SeatsLeft(tc.limit, tc.used); got != tc.left {
			t.Errorf("SeatsLeft(%d, %d) = %d, want %d", tc.limit, tc.used, got, tc.left)
		}
		if got := NearCap(tc.limit, tc.used); got != tc.near {
			t.Errorf("NearCap(%d, %d) = %v, want %v", tc.limit, tc.used, got, tc.near)
		}
	}
}

func TestPeriodMonths(t *testing.T) {
	if PeriodMonths(CycleYearly) != 12 || PeriodMonths(CycleMonthly) != 1 {
		t.Error("period months do not match the cycles")
	}
}
