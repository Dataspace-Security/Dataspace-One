package tenancy

import (
	"context"
	"fmt"
	"time"
)

// Account state: what the console may do when the account, rather than the
// fleet, is the problem.
//
// A trial that ended, a card that was declined, a workspace Dataspace
// suspended. Each state says what still works, what stopped, and the one
// action that fixes it -- and in every one of them the agents keep enforcing
// the last published bundle. Only the console degrades. This file is the
// whole policy, as a pure function of the tenant's billing facts and the
// clock, so that the rules the API enforces and the rules the tests state
// are the same text.

// Tenant is the billing-relevant slice of a tenant row. A copy rather than
// the store's own model: this package carries the principal and must not
// grow a database dependency, so the API layer maps the row into this.
type Tenant struct {
	// Plan is "trial" until a plan is chosen and "cancelled" once a
	// subscription has run out (the billing sweep sets it at period end);
	// anything else is paid.
	Plan string
	// TrialEndsAt is when a trial stops; nil means an open-ended trial that
	// never degrades (a tenant created before trials had a clock).
	TrialEndsAt *time.Time
	// SuspendedAt and SuspendedReason are set by the platform, or by the
	// dunning tick at day 30 with reason "non_payment".
	SuspendedAt     *time.Time
	SuspendedReason string
	// PaymentFailedAt is the dunning clock; nil means payment is fine.
	// DunningStep is the furthest step the tick has recorded, so the state
	// is never behind what was already announced.
	PaymentFailedAt *time.Time
	DunningStep     int
	// ReadOnlySince records when the console was first observed read-only.
	ReadOnlySince *time.Time
}

// Mode is which of the account states a tenant is in.
type Mode string

const (
	ModeActive     Mode = "active"
	ModeTrial      Mode = "trial"
	ModeTrialEnded Mode = "trial_ended"
	ModeDunning    Mode = "dunning"
	ModeReadOnly   Mode = "read_only"
	ModeSuspended  Mode = "suspended"
)

// Banner is what the console shows at the top of every page, when anything
// needs saying. Audience narrows who sees it: a declined card is the owner's
// problem for the first week, and showing an analyst a billing notice they
// cannot act on only trains everyone to ignore the strip.
type Banner struct {
	Tone   string `json:"tone"` // info | warn | crit
	Text   string `json:"text"`
	Action string `json:"action,omitempty"`
	// Audience is "owner", "admin" (owner or admin) or "all".
	Audience string `json:"audience"`
}

// State is the account's current standing, as the API reports it.
type State struct {
	Mode          Mode    `json:"mode"`
	Banner        *Banner `json:"banner"`
	WriteAllowed  bool    `json:"write_allowed"`
	EnrollAllowed bool    `json:"enroll_allowed"`
	// The facts the mode was derived from, so the console can print dates
	// ("Your trial ended on 15 Oct") rather than recomputing them.
	Plan            string     `json:"plan"`
	TrialEndsAt     *time.Time `json:"trial_ends_at,omitempty"`
	TrialDaysLeft   *int       `json:"trial_days_left,omitempty"`
	PaymentFailedAt *time.Time `json:"payment_failed_at,omitempty"`
	DunningStep     int        `json:"dunning_step"`
	ReadOnlySince   *time.Time `json:"read_only_since,omitempty"`
	SuspendedAt     *time.Time `json:"suspended_at,omitempty"`
	SuspendedReason string     `json:"suspended_reason,omitempty"`
	// DataKeptUntil is the end of the 30-day window after the console went
	// read-only or the account was suspended, during which nothing is
	// deleted and owners can still export.
	DataKeptUntil *time.Time `json:"data_kept_until,omitempty"`
}

// The dunning schedule, in days after payment_failed_at. Step n starts on
// DunningDays[n-1]: warn, warn, critical, read-only, suspended.
var DunningDays = [5]int{0, 3, 7, 14, 30}

// TrialBannerDays is how many days before the end the trial countdown
// appears: day 10 of a 14-day trial, as the board puts it.
const TrialBannerDays = 4

// DataRetentionAfterStop is how long data is kept once the console goes
// read-only or the account is suspended.
const DataRetentionAfterStop = 30 * 24 * time.Hour

// DunningStepAt is the dunning step implied by how long ago payment failed:
// 1 the day it failed, 5 thirty days on. Zero when payment has not failed.
func DunningStepAt(failedAt *time.Time, now time.Time) int {
	if failedAt == nil {
		return 0
	}
	step := 0
	for i, day := range DunningDays {
		if !now.Before(failedAt.Add(time.Duration(day) * 24 * time.Hour)) {
			step = i + 1
		}
	}
	if step == 0 {
		// payment_failed_at in the future, which a clock skew can produce;
		// treat it as "just failed" rather than "not failed".
		step = 1
	}
	return step
}

// AccountState decides the account's standing at `now`.
//
// Worst first, the same order the licence banner uses: a suspension wins over
// everything, then a read-only state (dunning day 14, a cancelled
// subscription, trial ended), then the warnings. Every branch sets both permissions explicitly so a new mode
// cannot inherit "allowed" by omission.
func AccountState(t Tenant, now time.Time) State {
	s := State{
		Plan: t.Plan, TrialEndsAt: t.TrialEndsAt, PaymentFailedAt: t.PaymentFailedAt,
		ReadOnlySince: t.ReadOnlySince, SuspendedAt: t.SuspendedAt,
		SuspendedReason: t.SuspendedReason,
	}

	// The step is the later of what the tick recorded and what the clock
	// says, so a tenant is never shown a softer state than the one already
	// announced, and never a stale one between two ticks.
	step := DunningStepAt(t.PaymentFailedAt, now)
	if t.PaymentFailedAt != nil && t.DunningStep > step {
		step = t.DunningStep
	}
	s.DunningStep = step

	if t.SuspendedAt != nil || step >= 5 {
		s.Mode = ModeSuspended
		s.WriteAllowed, s.EnrollAllowed = false, false
		since := now
		if t.SuspendedAt != nil {
			since = *t.SuspendedAt
		}
		kept := since.Add(DataRetentionAfterStop)
		s.DataKeptUntil = &kept
		reason := t.SuspendedReason
		if reason == "" {
			reason = "non_payment"
		}
		s.SuspendedReason = reason
		s.Banner = &Banner{
			Tone: "crit", Audience: "all", Action: "Contact support",
			Text: fmt.Sprintf("Suspended for %s. Owners can read and export for 30 days.", suspendReasonText(reason)),
		}
		return s
	}

	if step >= 4 {
		s.Mode = ModeReadOnly
		s.WriteAllowed, s.EnrollAllowed = false, false
		s.DataKeptUntil = keptUntil(t.ReadOnlySince, t.PaymentFailedAt.Add(14*24*time.Hour))
		s.Banner = &Banner{
			Tone: "crit", Audience: "all", Action: "Update card",
			Text: "Read-only: payment 14 days overdue. Agents keep enforcing.",
		}
		return s
	}

	if t.Plan == "cancelled" {
		// A subscription that ran out: the same standing as an ended
		// trial -- read-only, nothing deleted, one way out -- under the
		// read-only mode, since there is no trial date to print. The
		// clock for the retention window is when the sweep first saw it
		// read-only; until it has, "now" is the honest answer.
		s.Mode = ModeReadOnly
		s.WriteAllowed, s.EnrollAllowed = false, false
		s.DataKeptUntil = keptUntil(t.ReadOnlySince, now)
		s.Banner = &Banner{
			Tone: "crit", Audience: "all", Action: "Choose a plan",
			Text: "Subscription ended. Console is read-only.",
		}
		return s
	}

	if t.Plan == "trial" && t.TrialEndsAt != nil && !now.Before(*t.TrialEndsAt) {
		s.Mode = ModeTrialEnded
		s.WriteAllowed, s.EnrollAllowed = false, false
		s.DataKeptUntil = keptUntil(t.ReadOnlySince, *t.TrialEndsAt)
		s.Banner = &Banner{
			Tone: "crit", Audience: "all", Action: "Choose a plan",
			Text: "Trial ended. Console is read-only.",
		}
		return s
	}

	if step >= 1 {
		s.Mode = ModeDunning
		s.WriteAllowed, s.EnrollAllowed = true, true
		failed := *t.PaymentFailedAt
		switch step {
		case 1:
			s.Banner = &Banner{
				Tone: "warn", Audience: "owner", Action: "Update card",
				Text: fmt.Sprintf("We could not charge your card. We will retry on %s.", day(failed.Add(3*24*time.Hour))),
			}
		case 2:
			s.Banner = &Banner{
				Tone: "warn", Audience: "owner", Action: "Update card",
				Text: fmt.Sprintf("Second attempt failed. Update the card to avoid interruption on %s.", day(failed.Add(7*24*time.Hour))),
			}
		default:
			s.Banner = &Banner{
				Tone: "crit", Audience: "admin", Action: "Update card",
				Text: fmt.Sprintf("Payment overdue. Console goes read-only on %s.", day(failed.Add(14*24*time.Hour))),
			}
		}
		return s
	}

	if t.Plan == "trial" {
		s.Mode = ModeTrial
		s.WriteAllowed, s.EnrollAllowed = true, true
		if t.TrialEndsAt != nil {
			left := daysUntil(*t.TrialEndsAt, now)
			s.TrialDaysLeft = &left
			if left <= TrialBannerDays {
				text := fmt.Sprintf("Trial ends in %d days.", left)
				switch left {
				case 0:
					text = "Trial ends today."
				case 1:
					text = "Trial ends tomorrow."
				}
				s.Banner = &Banner{Tone: "warn", Audience: "all", Action: "Choose a plan", Text: text}
			}
		}
		return s
	}

	s.Mode = ModeActive
	s.WriteAllowed, s.EnrollAllowed = true, true
	return s
}

// ForRole drops the banner when the caller is outside its audience. The
// permissions are unchanged: an analyst who sees no dunning notice is still
// refused writes on day 14, and the gate tells them why then.
func (s State) ForRole(role string) State {
	if s.Banner == nil {
		return s
	}
	switch s.Banner.Audience {
	case "owner":
		if role != "owner" {
			s.Banner = nil
		}
	case "admin":
		if role != "owner" && role != "admin" {
			s.Banner = nil
		}
	}
	return s
}

// SignInAllowed reports whether a user of the given role may start or keep
// a console session in this state. Only a suspension limits sign-in, and
// only to owners: they are the people who can read, export, and talk to
// support, and nobody else has anything to do in a suspended workspace.
func (s State) SignInAllowed(role string) bool {
	return s.Mode != ModeSuspended || role == "owner"
}

func suspendReasonText(reason string) string {
	switch reason {
	case "terms":
		return "a terms-of-service review"
	case "legal_hold":
		// The stored reason keeps its name, but a platform suspension writes
		// no legal_holds row and stops no deletion: it is a legal request,
		// not the owner-set retention hold.
		return "a legal request"
	default:
		return "non-payment"
	}
}

func keptUntil(since *time.Time, fallback time.Time) *time.Time {
	from := fallback
	if since != nil {
		from = *since
	}
	until := from.Add(DataRetentionAfterStop)
	return &until
}

// daysUntil rounds up: with 3.2 days left the console says "4 days", which
// is the number that gets a plan chosen before the gate appears. Under a
// day is "today", not "tomorrow".
func daysUntil(at, now time.Time) int {
	d := at.Sub(now)
	if d < 24*time.Hour {
		return 0
	}
	days := int(d / (24 * time.Hour))
	if d%(24*time.Hour) != 0 {
		days++
	}
	return days
}

func day(t time.Time) string {
	return t.UTC().Format("2 Jan")
}

type accountStateKey struct{}

// WithAccountState attaches the tenant's account state to a request. Called
// by the authentication middleware after the principal is resolved, and
// nowhere else, for the same reason WithPrincipal is.
func WithAccountState(ctx context.Context, s State) context.Context {
	return context.WithValue(ctx, accountStateKey{}, s)
}

// AccountStateFromContext returns the state the middleware attached, and
// false when none was (a request that did not pass through authenticate).
func AccountStateFromContext(ctx context.Context) (State, bool) {
	s, ok := ctx.Value(accountStateKey{}).(State)
	return s, ok
}
