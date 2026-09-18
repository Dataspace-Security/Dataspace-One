package discovery

import (
	"context"
	"sync"
	"time"
)

// rateLimiter is a token bucket over bytes read.
//
// Hand-rolled rather than pulled in, because the whole of what is needed is
// forty lines and the agent's dependency list is a supply-chain surface that
// ships to every endpoint in a bank (ADR-0009).
//
// The bucket holds one second of budget. That is deliberately small: a larger
// burst would let the scanner read a hundred megabytes at full speed the moment
// it starts, which is exactly the stall a user notices, and the point of the
// limiter is not the average but the absence of spikes.
type rateLimiter struct {
	mu sync.Mutex

	perSecond int64
	tokens    float64
	last      time.Time

	// now is swappable so a test can measure the limiter without waiting for
	// real seconds to pass.
	now   func() time.Time
	sleep func(context.Context, time.Duration)
}

func newRateLimiter(perSecond int64) *rateLimiter {
	if perSecond <= 0 {
		perSecond = DefaultBytesPerSecond
	}
	return &rateLimiter{
		perSecond: perSecond,
		tokens:    float64(perSecond),
		now:       time.Now,
		sleep:     sleepCtx,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// take blocks until n bytes of budget are available.
//
// A single file larger than one second of budget is allowed through rather than
// rejected: the caller has already decided to read it, and refusing here would
// mean a scanner that silently skips every large file. It simply costs more
// than a second of the budget, which the next call absorbs.
func (r *rateLimiter) take(ctx context.Context, n int64) {
	if n <= 0 {
		return
	}

	r.mu.Lock()
	now := r.now()
	if r.last.IsZero() {
		r.last = now
	}
	elapsed := now.Sub(r.last).Seconds()
	r.last = now

	r.tokens += elapsed * float64(r.perSecond)
	if max := float64(r.perSecond); r.tokens > max {
		r.tokens = max
	}

	r.tokens -= float64(n)
	deficit := r.tokens
	r.mu.Unlock()

	if deficit >= 0 {
		return
	}
	// Wait off the debt outside the lock, so a slow file does not block the
	// accounting for anything else.
	r.sleep(ctx, time.Duration(-deficit/float64(r.perSecond)*float64(time.Second)))
}
