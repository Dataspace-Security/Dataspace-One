package agent

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// uploadPause is the whole pacing policy of the upload loop, so it is tested as
// a pure function: what the agent waits after a 429, after a generic failure,
// after a backpressured 200 and after a plain success.
func TestUploadPause(t *testing.T) {
	// jitter() spreads by +/-20%; allow a little slack for float rounding.
	within := func(got, d time.Duration) bool {
		return got >= time.Duration(float64(d)*0.79) && got <= time.Duration(float64(d)*1.21)
	}

	t.Run("rate limited waits at least the hint and does not grow the backoff", func(t *testing.T) {
		b := newBackoff()
		hint := 30 * time.Second
		for i := 0; i < 50; i++ {
			got := uploadPause(&client.RateLimitedError{RetryAfter: hint}, protocol.BatchAck{}, b)
			if got < hint {
				t.Fatalf("paused %s, shorter than the server's %s hint", got, hint)
			}
			if got > time.Duration(float64(hint)*1.21) {
				t.Fatalf("paused %s, far beyond the %s hint", got, hint)
			}
		}
		if b.current != 0 {
			t.Errorf("a 429 grew the exponential backoff to %s; it must not", b.current)
		}
	})

	t.Run("rate limited with no hint waits at least a second", func(t *testing.T) {
		got := uploadPause(&client.RateLimitedError{}, protocol.BatchAck{}, newBackoff())
		if got < time.Second {
			t.Errorf("paused %s, want at least 1s", got)
		}
	})

	t.Run("rate limited is capped at fifteen minutes", func(t *testing.T) {
		got := uploadPause(&client.RateLimitedError{RetryAfter: 24 * time.Hour}, protocol.BatchAck{}, newBackoff())
		if got > 15*time.Minute {
			t.Errorf("paused %s, want at most 15m", got)
		}
	})

	t.Run("a wrapped rate limit is still recognised", func(t *testing.T) {
		err := fmt.Errorf("upload: %w", &client.RateLimitedError{RetryAfter: 10 * time.Second})
		b := newBackoff()
		if got := uploadPause(err, protocol.BatchAck{}, b); got < 10*time.Second {
			t.Errorf("paused %s, want at least 10s", got)
		}
	})

	t.Run("a generic error grows the exponential backoff", func(t *testing.T) {
		b := newBackoff()
		first := uploadPause(errors.New("connection refused"), protocol.BatchAck{}, b)
		if !within(first, time.Second) {
			t.Errorf("first failure paused %s, want about 1s", first)
		}
		second := uploadPause(errors.New("connection refused"), protocol.BatchAck{}, b)
		if !within(second, 2*time.Second) {
			t.Errorf("second failure paused %s, want about 2s", second)
		}
	})

	t.Run("backpressure paces the next batch and resets the backoff", func(t *testing.T) {
		b := newBackoff()
		b.current = 40 * time.Second
		ack := protocol.BatchAck{Backpressure: true, RetryAfter: 20 * time.Second}
		got := uploadPause(nil, ack, b)
		if !within(got, 20*time.Second) {
			t.Errorf("paused %s, want about 20s", got)
		}
		if b.current != 0 {
			t.Errorf("backoff = %s after an answered batch, want reset", b.current)
		}
	})

	t.Run("backpressure is capped at five minutes", func(t *testing.T) {
		ack := protocol.BatchAck{Backpressure: true, RetryAfter: time.Hour}
		if got := uploadPause(nil, ack, newBackoff()); got > 5*time.Minute {
			t.Errorf("paused %s, want at most 5m", got)
		}
	})

	t.Run("plain success does not pause", func(t *testing.T) {
		if got := uploadPause(nil, protocol.BatchAck{}, newBackoff()); got != 0 {
			t.Errorf("paused %s after a plain success, want 0", got)
		}
	})
}
