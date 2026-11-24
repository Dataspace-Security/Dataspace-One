package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeClock lets a test step through a 30-minute retry budget instantly.
type fakeClock struct {
	t      time.Time
	slept  []time.Duration
	random float64
}

func (c *fakeClock) opts(budget time.Duration) EnrollRetry {
	return EnrollRetry{
		Budget: budget,
		Now:    func() time.Time { return c.t },
		Sleep: func(_ context.Context, d time.Duration) error {
			c.slept = append(c.slept, d)
			c.t = c.t.Add(d)
			return nil
		},
		Rand: func() float64 { return c.random },
	}
}

func TestEnrolmentWaitsOutTheThrottleAndThenSucceeds(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0), random: 0.5}
	calls := 0
	got, err := EnrollWithRetry(context.Background(), clock.opts(0), func(context.Context) (string, error) {
		calls++
		if calls < 3 {
			return "", &RateLimitedError{RetryAfter: 5 * time.Minute}
		}
		return "enrolled", nil
	})
	if err != nil || got != "enrolled" {
		t.Fatalf("got %q, %v", got, err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
	// Retry-After plus a quarter (random 0.5 of up to half again), never less
	// than the server asked for.
	for _, d := range clock.slept {
		if d != 5*time.Minute+75*time.Second {
			t.Fatalf("slept %s, want 6m15s", d)
		}
	}
}

func TestEnrolmentBacksOffWhenTheServerGivesNoHint(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	_, _ = EnrollWithRetry(context.Background(), clock.opts(0), func(context.Context) (int, error) {
		calls++
		if calls < 6 {
			return 0, &RateLimitedError{}
		}
		return 1, nil
	})
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute}
	if len(clock.slept) != len(want) {
		t.Fatalf("slept %v, want %v", clock.slept, want)
	}
	for i := range want {
		if clock.slept[i] != want[i] {
			t.Fatalf("slept %v, want %v", clock.slept, want)
		}
	}
}

func TestEnrolmentGivesUpWhenTheBudgetRunsOut(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	_, err := EnrollWithRetry(context.Background(), clock.opts(30*time.Minute), func(context.Context) (int, error) {
		calls++
		return 0, &RateLimitedError{RetryAfter: 5 * time.Minute}
	})
	var limited *RateLimitedError
	if !errors.As(err, &limited) {
		t.Fatalf("err = %v, want the 429 kept", err)
	}
	if !strings.Contains(err.Error(), "still being rate limited") {
		t.Fatalf("err = %v, want a plain explanation", err)
	}
	if calls != 7 { // six waits of 5m fit in 30m
		t.Fatalf("calls = %d, want 7", calls)
	}
}

func TestOnlyAThrottleIsRetried(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	refused := errors.New("client: enroll rejected: invalid token")
	_, err := EnrollWithRetry(context.Background(), clock.opts(0), func(context.Context) (int, error) {
		calls++
		return 0, refused
	})
	if !errors.Is(err, refused) || calls != 1 {
		t.Fatalf("err = %v after %d calls, want the refusal at once", err, calls)
	}
}

func TestANegativeBudgetDoesNotRetry(t *testing.T) {
	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	_, err := EnrollWithRetry(context.Background(), clock.opts(-1), func(context.Context) (int, error) {
		calls++
		return 0, &RateLimitedError{}
	})
	if err == nil || calls != 1 {
		t.Fatalf("err = %v after %d calls", err, calls)
	}
}

func TestEnrollReportsA429AsRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "300")
		http.Error(w, `{"error":"too many attempts; try again later"}`, http.StatusTooManyRequests)
	}))
	defer srv.Close()
	_, err := Enroll(context.Background(), srv.URL, "tok", MachineInfo{MachineID: "m", Hostname: "h"}, false)
	var limited *RateLimitedError
	if !errors.As(err, &limited) || limited.RetryAfter != 5*time.Minute {
		t.Fatalf("err = %v, want a RateLimitedError with 5m", err)
	}
}
