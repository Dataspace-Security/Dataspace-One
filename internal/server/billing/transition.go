package billing

import "time"

// State is the subscription as the tenants row holds it: the columns the
// period-end transition reads and writes, and nothing else.
type State struct {
	Plan              string
	Cycle             string
	PendingPlan       *string
	PeriodEndsAt      *time.Time
	CancelAtPeriodEnd bool
}

// Outcome names what Transition did, so the sweep can record a plan change
// and issue an invoice only when one is due.
type Outcome string

const (
	// OutcomeNone: the period has not ended, or there is no period.
	OutcomeNone Outcome = "none"
	// OutcomeRenewed: the same plan rolls into a new period.
	OutcomeRenewed Outcome = "renewed"
	// OutcomeSwitched: the pending plan took effect at period end.
	OutcomeSwitched Outcome = "switched"
	// OutcomeCancelled: the subscription ended.
	OutcomeCancelled Outcome = "cancelled"
)

// NextPeriodEnd rolls a period boundary forward by one cycle. From the
// boundary, not from now: a sweep that ran a day late must not hand the
// tenant a day it did not pay for.
func NextPeriodEnd(from time.Time, cycle string) time.Time {
	if cycle == CycleYearly {
		return from.AddDate(1, 0, 0)
	}
	return from.AddDate(0, 1, 0)
}

// Transition is the period-end rule, applied once. It is what the
// maintenance sweep calls per tenant, and the whole of its logic, so a test
// can prove the rule without a database.
//
// At period end, in this order: a cancellation wins over a pending plan,
// because "cancel" is the later and more final decision and a tenant who
// scheduled a downgrade and then cancelled meant the second; a pending plan
// takes effect and the period rolls forward; with neither, the plan simply
// renews. Before period end, or with no period at all (a trial, or an
// already-cancelled workspace), nothing moves.
func Transition(s State, now time.Time) (State, Outcome) {
	if s.PeriodEndsAt == nil || now.Before(*s.PeriodEndsAt) || s.Plan == PlanCancelled {
		return s, OutcomeNone
	}
	next := s
	if s.CancelAtPeriodEnd {
		next.Plan = PlanCancelled
		next.PendingPlan = nil
		next.PeriodEndsAt = nil
		next.CancelAtPeriodEnd = false
		return next, OutcomeCancelled
	}
	end := NextPeriodEnd(*s.PeriodEndsAt, s.Cycle)
	next.PeriodEndsAt = &end
	if s.PendingPlan != nil && *s.PendingPlan != s.Plan {
		next.Plan = *s.PendingPlan
		next.PendingPlan = nil
		return next, OutcomeSwitched
	}
	next.PendingPlan = nil
	return next, OutcomeRenewed
}
