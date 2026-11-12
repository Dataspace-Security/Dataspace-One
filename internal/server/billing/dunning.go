package billing

import (
	"time"
)

// Dunning: the states a failed charge leaves an account in, and the pure
// machine that says which one it is at a given instant.
//
// The machine is data and a function, no clock and no database of its own:
// it takes the moment the charge last failed and a "now", and answers with a
// state. The persistence half is tenants.dunning_state (0087), which a
// provider webhook writes when it says something changed; the reader half
// recomputes from the clock on demand, so a stopped worker can never leave
// a tenant in a state the clock does not support. This is the same two-
// halves split the break-glass grant makes (expiry in SQL at read time,
// record written once), and it keeps the machine unit-testable without a
// database, which is the point.
//
// The schedule agrees with the account's: tenancy's dunning clock marks the
// console read-only at day 14 and suspends at day 30, so the service-stop
// here lands on the same day 30 -- the two views of "the customer stopped
// paying" must not disagree with each other.

// DunningState is the vocabulary: tenants.dunning_state and every answer
// this machine gives.
type DunningState string

const (
	// DunningCurrent: the charge is in, or nothing has failed; the account
	// is in good standing.
	DunningCurrent DunningState = "current"
	// DunningPastDue: the charge failed within the first week; the invoice
	// is owed and a reminder is going out, but nothing stops.
	DunningPastDue DunningState = "past_due"
	// DunningGrace: past the first week, inside the second; the reminders
	// are firmer, the console goes read-only at the 14-day mark (tenancy's
	// rule, not this machine's), and the account still works.
	DunningGrace DunningState = "grace"
	// DunningServiceStopped: day 30 and on; service stops -- the console is
	// suspended for non-payment by tenancy's own sweep, and this state is
	// the billing side's record that the stop is a money matter, not a
	// legal hold.
	DunningServiceStopped DunningState = "service_stopped"
)

// The schedule, in days from the failed charge:
//
//	[0, 7)  past_due
//	[7, 30) grace
//	[30, ∞) service_stopped
const (
	// GraceAfterDays is the end of the past_due window: a week of reminders
	// before the state hardens.
	GraceAfterDays = 7
	// ServiceStopAfterDays is the end of the grace window and the day the
	// service stops. Equals tenancy's day-30 suspension, for the reason
	// the package comment gives.
	ServiceStopAfterDays = 30
)

var knownDunningStates = map[DunningState]bool{
	DunningCurrent:        true,
	DunningPastDue:        true,
	DunningGrace:          true,
	DunningServiceStopped: true,
}

// Valid reports whether s is one of the four. The schema's check constraint
// is the backstop; this is the Go side's, so a provider bug that invents a
// state is refused before it reaches the database.
func (s DunningState) Valid() bool { return knownDunningStates[s] }

// ServiceStopped reports whether service is off at this state, which is the
// one the console banner and the entitlement gate ask.
func (s DunningState) ServiceStopped() bool { return s == DunningServiceStopped }

// DunningStateAt is the machine: which state an account is in at now, given
// the moment the charge last failed. Zero failedAt means "nothing has
// failed" and the answer is Current; a now before failedAt (clock skew, a
// late-dated event) reads as "just failed", the same direction
// tenancy.DunningStepAt takes for its step.
func DunningStateAt(failedAt time.Time, now time.Time) DunningState {
	if failedAt.IsZero() {
		return DunningCurrent
	}
	elapsed := now.Sub(failedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	switch {
	case elapsed < time.Duration(GraceAfterDays)*24*time.Hour:
		return DunningPastDue
	case elapsed < time.Duration(ServiceStopAfterDays)*24*time.Hour:
		return DunningGrace
	default:
		return DunningServiceStopped
	}
}

// ServiceStopDate is when a charge that failed at failedAt stops the
// service, for the "you will be stopped on <date>" line a reminder email
// needs.
func ServiceStopDate(failedAt time.Time) time.Time {
	return failedAt.Add(time.Duration(ServiceStopAfterDays) * 24 * time.Hour)
}

// Recovered is the state a successful charge leaves: the clock and the
// record both clear, together, at now.
func Recovered(now time.Time) (state DunningState, at *time.Time) {
	return DunningCurrent, &now
}

// EventEffect is what one provider webhook event does to the machine's
// record: the new state, the moment it was computed, and whether a failed
// charge starts (or refreshes) the clock. Pure, for the same reason Step is:
// the ingress that applies it has one place to look for "what does this
// event mean" and a test can prove it.
type EventEffect struct {
	// State is what the record becomes.
	State DunningState
	// StateAt is the moment State was computed, nil when the record
	// clears.
	StateAt *time.Time
	// FailedAt is when the charge's clock starts: the event's moment on a
	// new failure, nil when the event does not touch the clock.
	FailedAt *time.Time
}

// EffectOf turns one ledger event (the vocabulary in provider.go) into the
// machine's answer. A failed charge is a start, not a refresh: a second
// failed retry on an open invoice does not restart the thirty days, for the
// reason MarkPaymentFailed in the store gives. A success recovers; a refund
// neither starts nor clears the clock -- the money went back, the payment
// question is settled, and what state the account ends in is the caller's
// (the ledger's, not this machine's).
func EffectOf(kind string, now time.Time) EventEffect {
	switch kind {
	case EventChargeFailed:
		return EventEffect{State: DunningPastDue, StateAt: &now, FailedAt: &now}
	case EventChargeSucceeded:
		state, at := Recovered(now)
		return EventEffect{State: state, StateAt: at}
	default:
		// EventRefundIssued and anything unknown: the machine is not
		// moved. Returning a zero effect rather than an error keeps the
		// ingress's decision to apply the event at all a separate,
		// checkable question (KnownEvent).
		return EventEffect{}
	}
}
