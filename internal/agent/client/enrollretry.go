package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"
)

// DefaultEnrollRetryBudget is how long enrol and install keep retrying a
// throttled enrolment before giving up. The listener allows a fixed number of
// enrolments per window from one address (30 per 5 minutes by default), so a
// pilot of a few dozen machines behind one NAT address finishes well inside it.
const DefaultEnrollRetryBudget = 30 * time.Minute

// enrollRetryFloor and enrollRetryCeiling bound the wait when the server sent
// no Retry-After: doubling from the floor, never past the ceiling.
const (
	enrollRetryFloor   = 30 * time.Second
	enrollRetryCeiling = 5 * time.Minute
)

// EnrollRetry says how EnrollWithRetry waits. The zero value retries for
// DefaultEnrollRetryBudget with real time.
type EnrollRetry struct {
	// Budget is the total time to keep trying; zero means
	// DefaultEnrollRetryBudget and a negative value means do not retry.
	Budget time.Duration
	Log    *slog.Logger

	// Seams for tests.
	Now   func() time.Time
	Sleep func(context.Context, time.Duration) error
	Rand  func() float64
}

// EnrollWithRetry calls enrol until it succeeds, fails for a reason other than
// a 429, or the budget runs out. Only a 429 is retried: a bad token or a
// refused certificate request will not get better by waiting.
//
// Each wait is the server's Retry-After (or a doubling backoff when it sent
// none) plus up to half again at random, upward only: machines throttled
// together are spread out, and none comes back before it was told to.
func EnrollWithRetry[T any](ctx context.Context, opts EnrollRetry, enrol func(context.Context) (T, error)) (T, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	random := opts.Rand
	if random == nil {
		random = rand.Float64
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	budget := opts.Budget
	if budget == 0 {
		budget = DefaultEnrollRetryBudget
	}
	deadline := now().Add(budget)
	backoff := enrollRetryFloor

	for attempt := 1; ; attempt++ {
		out, err := enrol(ctx)
		var limited *RateLimitedError
		if err == nil || !errors.As(err, &limited) || budget < 0 {
			return out, err
		}
		base := limited.RetryAfter
		if base <= 0 {
			base = backoff
			backoff = min(backoff*2, enrollRetryCeiling)
		}
		wait := base + time.Duration(random()*float64(base)/2)
		left := deadline.Sub(now())
		if wait > left {
			return out, fmt.Errorf("enrolment is still being rate limited after %s; "+
				"too many machines are enrolling from this network address at once. "+
				"Try again in a few minutes, or ask the operator to raise -agent-enroll-rate-limit: %w",
				budget.Round(time.Second), err)
		}
		log.Warn("the control plane is limiting enrolments from this network address; waiting before trying again",
			"attempt", attempt, "wait", wait.Round(time.Second), "giving_up_in", left.Round(time.Second))
		if err := sleep(ctx, wait); err != nil {
			return out, err
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
