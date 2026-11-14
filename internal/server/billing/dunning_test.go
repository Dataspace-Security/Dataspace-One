package billing

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The dunning machine is pure, so its test is pure: a table of (failed at,
// now) pairs and the state the account must be in. No database, no provider,
// no clock of its own -- which is exactly the property that keeps a stopped
// worker from ever leaving a tenant in a state the clock does not support.

func TestDunningStateAtWalksTheSchedule(t *testing.T) {
	failed := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	at := func(days int, hours ...int) time.Time {
		t := failed.Add(time.Duration(days) * 24 * time.Hour)
		for _, h := range hours {
			t = t.Add(time.Duration(h) * time.Hour)
		}
		return t
	}

	tests := []struct {
		name     string
		failedAt *time.Time
		now      time.Time
		want     DunningState
	}{
		{"nothing failed", nil, at(5), DunningCurrent},
		{"just failed", &failed, at(0), DunningPastDue},
		{"day one", &failed, at(1), DunningPastDue},
		{"six days in, still in the first week", &failed, at(6, 23), DunningPastDue},
		{"the 7-day boundary itself is grace", &failed, at(7), DunningGrace},
		{"day 14, the read-only mark, is still inside grace", &failed, at(14), DunningGrace},
		{"day 29, the last of the grace window", &failed, at(29, 23), DunningGrace},
		{"the 30-day boundary itself stops service", &failed, at(30), DunningServiceStopped},
		{"a month on, still stopped", &failed, at(90), DunningServiceStopped},
		// The late-dated event: now before failedAt, which clock skew or a
		// badly stamped webhook produces. The answer is "just failed", the
		// direction the step machine takes for the same input.
		{"now before failedAt", &failed, at(-1), DunningPastDue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var failedAt time.Time
			if tt.failedAt != nil {
				failedAt = *tt.failedAt
			}
			if got := DunningStateAt(failedAt, tt.now); got != tt.want {
				t.Errorf("DunningStateAt = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestServiceStopDateIsThirtyDaysFromFailure(t *testing.T) {
	failed := time.Date(2026, time.July, 4, 0, 0, 0, 0, time.UTC)
	if got := ServiceStopDate(failed); !got.Equal(failed.Add(30 * 24 * time.Hour)) {
		t.Errorf("stop date = %s, want 30 days on", got)
	}
	// The two views of "the customer stopped paying" must land on the same
	// day: the machine here stops service at 30, and the account's own
	// suspension (tenancy's day-30 step) is the other half of that number.
	// The import is test-only: the machine stays pure, this just proves the
	// schedules did not drift apart.
	if got, want := int(ServiceStopAfterDays), tenancy.DunningDays[len(tenancy.DunningDays)-1]; got != want {
		t.Errorf("ServiceStopAfterDays = %d, the account suspends at day %d; the two must agree", got, want)
	}
}

func TestEffectOfIsTheMachineAnswerForOneEvent(t *testing.T) {
	now := time.Date(2026, time.August, 2, 0, 0, 0, 0, time.UTC)

	failed := EffectOf(EventChargeFailed, now)
	if failed.State != DunningPastDue || failed.StateAt == nil || !failed.StateAt.Equal(now) ||
		failed.FailedAt == nil || !failed.FailedAt.Equal(now) {
		t.Errorf("failed charge effect = %+v, want past_due with the clock started at now", failed)
	}

	ok := EffectOf(EventChargeSucceeded, now)
	if ok.State != DunningCurrent || ok.StateAt == nil || !ok.StateAt.Equal(now) || ok.FailedAt != nil {
		t.Errorf("successful charge effect = %+v, want recovered with no clock", ok)
	}

	// A refund settled the money without moving the dunning machine: the
	// zero effect, so the ingress's "do I act at all" is a separate,
	// checkable question from "what does this mean".
	refunded := EffectOf(EventRefundIssued, now)
	if refunded != (EventEffect{}) {
		t.Errorf("refund effect = %+v, want the machine untouched", refunded)
	}
}

func TestEverySchemaStateIsValid(t *testing.T) {
	// The vocabulary the 0087 check constraint accepts, each of it: a Go
	// value the schema would reject is a provider bug caught before the
	// database sees it.
	for _, s := range []DunningState{DunningCurrent, DunningPastDue, DunningGrace, DunningServiceStopped} {
		if !s.Valid() {
			t.Errorf("%s is not valid", s)
		}
	}
	for _, invented := range []DunningState{"bounced", "", "CURRENT"} {
		if invented.Valid() {
			t.Errorf("invented state %q passed Valid; the vocabulary is not closed", invented)
		}
	}
}
