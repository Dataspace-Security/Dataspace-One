package billing

import (
	"errors"
	"time"
)

// NextInvoice is the seat invoice the period-end sweep will issue next, as
// far as today's state decides it (GC11): the same rule Transition and
// rollTenant apply, run forward once without writing anything.
type NextInvoice struct {
	// At is when it is issued: the end of the current period.
	At          time.Time `json:"at"`
	Plan        string    `json:"plan"`
	Cycle       string    `json:"cycle"`
	Seats       int       `json:"seats"`
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	AmountPaise int64     `json:"amount_paise"`
	Currency    string    `json:"currency"`
}

// ForecastNextInvoice says what the next seat invoice will be, or nil when
// none will be issued at period end: no period (a trial, a cancelled
// workspace), a cancellation scheduled for period end, or a plan priced per
// contract with no negotiated per-device price -- rollTenant issues nothing
// for that one either. The amount is what IssuePeriodInvoice would charge:
// the plan's (or the negotiated) per-device price times the seat limit for
// one period. Metered add-ons, which depend on use, are not forecast.
func ForecastNextInvoice(s State, seats int, custom CustomPrices) (*NextInvoice, error) {
	if s.PeriodEndsAt == nil || s.Plan == PlanCancelled || s.Plan == PlanTrial || s.CancelAtPeriodEnd {
		return nil, nil
	}
	next, outcome := Transition(s, *s.PeriodEndsAt)
	if outcome != OutcomeRenewed && outcome != OutcomeSwitched {
		return nil, nil
	}
	monthly, err := MonthlyTotalWith(next.Plan, s.Cycle, seats, custom)
	if errors.Is(err, ErrCustomPlan) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &NextInvoice{
		At: *s.PeriodEndsAt, Plan: next.Plan, Cycle: s.Cycle, Seats: seats,
		PeriodStart: *s.PeriodEndsAt, PeriodEnd: *next.PeriodEndsAt,
		AmountPaise: monthly * int64(PeriodMonths(s.Cycle)), Currency: "INR",
	}, nil
}
