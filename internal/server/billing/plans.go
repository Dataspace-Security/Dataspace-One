// Package billing is the plan catalogue, the arithmetic over it, and the
// period-end transition a workspace's subscription goes through.
//
// Everything here is data and pure functions. The money lives in the store
// (invoices, plan_changes, the plan columns on tenants); the HTTP surface
// lives in internal/server/api/billing.go. This package is what both of
// those agree on, and it is the one place a price is written down.
//
// The payment provider is a seam (provider.go), and it now has a default
// implementation that is real but collects nothing: Manual records what is
// owed; providers/dryrun.go runs the same charge, refund and webhook path a
// contracted gateway will take, without a bank, so "who collects" can be
// chosen per deployment. The ledger's dunning states (dunning.go) are a
// pure machine over the provider's events, and metered.go builds an
// invoice from per-endpoint metering the way the usage page meters.
package billing

import (
	"errors"
	"fmt"
)

// Plan keys. The strings are what the tenants.plan column holds, so they are
// part of the schema, not just of this package.
const (
	PlanTrial      = "trial"
	PlanStarter    = "starter"
	PlanTeam       = "team"
	PlanEnterprise = "enterprise"
	PlanCancelled  = "cancelled"
)

// Billing cycles, the tenants.billing_cycle vocabulary.
const (
	CycleMonthly = "monthly"
	CycleYearly  = "yearly"
)

// Plan is one row of the catalogue.
//
// Prices are per device per month, in paise, for each cycle: the yearly
// figure is what a seat costs each month when the year is paid up front,
// which is how the board quotes it ("Rs 92 / device / mo, billed yearly").
// Custom marks a plan with no list price, where the button says "Talk to
// sales" rather than "Upgrade now".
type Plan struct {
	Key  string
	Name string
	// MonthlyPaise and YearlyPaise are per seat per month. Zero on a Custom
	// plan.
	MonthlyPaise int64
	YearlyPaise  int64
	// MaxDevices is the seat ceiling, 0 for unlimited.
	MaxDevices int
	Custom     bool
	Features   []string
}

// Plans is the catalogue, in ascending order: the position of a plan in
// this slice is its rank, and a change to a later entry is an upgrade.
//
// The numbers match the Billing board: Starter Rs 60 monthly or Rs 50 yearly
// per device, capped at 50 devices; Team Rs 110 or Rs 92, unlimited;
// Enterprise priced per contract.
var Plans = []Plan{
	{
		Key: PlanStarter, Name: "Starter",
		MonthlyPaise: 60_00, YearlyPaise: 50_00, MaxDevices: 50,
		Features: []string{
			"Up to 50 devices",
			"Uploads, USB, clipboard, print",
			"Aadhaar, PAN and 14 more detectors",
			"30-day retention",
		},
	},
	{
		Key: PlanTeam, Name: "Team",
		MonthlyPaise: 110_00, YearlyPaise: 92_00,
		Features: []string{
			"Unlimited devices",
			"AI-prompt channel, EDM datasets",
			"SIEM, ticketing, SSO",
			"1-year retention",
		},
	},
	{
		Key: PlanEnterprise, Name: "Enterprise", Custom: true,
		Features: []string{
			"Dedicated region, SCIM",
			"Audit export, 7-year retention",
			"Signed DPA and SLA",
			"Named support engineer",
		},
	},
}

var (
	ErrUnknownPlan  = errors.New("billing: unknown plan")
	ErrUnknownCycle = errors.New("billing: unknown billing cycle")
	ErrCustomPlan   = errors.New("billing: plan is priced per contract")
)

// Find returns the catalogue entry for key.
func Find(key string) (Plan, bool) {
	for _, p := range Plans {
		if p.Key == key {
			return p, true
		}
	}
	return Plan{}, false
}

// ValidCycle reports whether cycle is one the schema accepts.
func ValidCycle(cycle string) bool {
	return cycle == CycleMonthly || cycle == CycleYearly
}

// PerSeat is the per-device monthly price in paise for a plan on a cycle.
// ErrCustomPlan for Enterprise: the number does not exist, and 0 would read
// as free.
func PerSeat(plan, cycle string) (int64, error) {
	p, ok := Find(plan)
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownPlan, plan)
	}
	if p.Custom {
		return 0, ErrCustomPlan
	}
	switch cycle {
	case CycleMonthly:
		return p.MonthlyPaise, nil
	case CycleYearly:
		return p.YearlyPaise, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnknownCycle, cycle)
	}
}

// MonthlyTotal is what a workspace pays per month, in paise, for seats on a
// plan and cycle. Pure: the same inputs always give the same number, which
// is the property an invoice line needs.
func MonthlyTotal(plan, cycle string, seats int) (int64, error) {
	if seats < 0 {
		return 0, fmt.Errorf("billing: negative seat count %d", seats)
	}
	per, err := PerSeat(plan, cycle)
	if err != nil {
		return 0, err
	}
	return per * int64(seats), nil
}

// PeriodMonths is how many months one billing period on cycle covers, which
// is also the multiplier from MonthlyTotal to an invoice amount.
func PeriodMonths(cycle string) int {
	if cycle == CycleYearly {
		return 12
	}
	return 1
}

// Rank orders plans for the upgrade/downgrade decision. Trial and cancelled
// sit below every paid plan, so moving off either is always an upgrade; an
// unknown plan ranks with them rather than above, so a typo in the column
// can never turn a downgrade into an immediate change.
func Rank(plan string) int {
	for i, p := range Plans {
		if p.Key == plan {
			return i + 1
		}
	}
	return 0
}

// Change is how a requested plan compares with the current one.
type Change string

const (
	ChangeSame      Change = "same"
	ChangeUpgrade   Change = "upgrade"
	ChangeDowngrade Change = "downgrade"
)

// Classify says whether moving from one plan to another applies now or at
// period end. A change of cycle alone, with the plan unchanged, is Same here;
// the handler treats a longer cycle as applying now and a shorter one as
// applying at period end, because that is the direction money moves.
func Classify(from, to string) Change {
	switch {
	case from == to:
		return ChangeSame
	case Rank(to) > Rank(from):
		return ChangeUpgrade
	default:
		return ChangeDowngrade
	}
}

// NearCapSeats is how close to the seat limit a workspace can get before the
// console warns and enrollment is about to start queueing. Ten: an
// onboarding batch is typically a handful of laptops at a time, and ten left
// is one batch's warning.
const NearCapSeats = 10

// SeatsLeft is limit minus used, never negative: a workspace that enrolled
// past its cap during the grace week has zero left, not minus three.
func SeatsLeft(limit, used int) int {
	if used >= limit {
		return 0
	}
	return limit - used
}

// NearCap is the rule the board's warning notice follows: within
// NearCapSeats of the limit, counting a workspace already over it.
func NearCap(limit, used int) bool {
	return SeatsLeft(limit, used) <= NearCapSeats
}

// SeatStep is how many seats the one-click "Add seats" button buys.
const SeatStep = 50
