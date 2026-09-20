package api

import (
	"net/http"
	"strconv"
	"time"
)

// Throttling POST /api/v1/session.
//
// internal/server/agentapi's own comment says its listener "is not a
// substitute for rate limiting at the edge" -- deferred to infrastructure
// outside this repository, by design. The console API had not even said
// that much: nothing bounded how many credential guesses a caller could
// make against the one endpoint that turns a bearer token into a session.
//
// loginRateLimitWindow and loginRateLimitMax are generous on purpose: this
// throttles brute force, not ordinary use, and a limit an analyst can trip
// by mistyping a token twice is a limit that gets disabled at the first
// support ticket.
const (
	loginRateLimitWindow = 5 * time.Minute
	loginRateLimitMax    = 20
)

// SetLoginRateLimit overrides the throttle on POST /api/v1/session, the same
// override pattern SetCommandPollTimeout and SetQueryWaitTimeout give
// tests -- without it, exercising the "over the limit" path costs every
// test loginRateLimitMax real attempts.
func (s *Server) SetLoginRateLimit(window time.Duration, max int) {
	if window > 0 {
		s.loginRateLimitWindow = window
	}
	if max > 0 {
		s.loginRateLimitMax = max
	}
}

func (s *Server) loginRateLimitWindowFor() time.Duration {
	if s.loginRateLimitWindow > 0 {
		return s.loginRateLimitWindow
	}
	return loginRateLimitWindow
}

func (s *Server) loginRateLimitMaxFor() int {
	if s.loginRateLimitMax > 0 {
		return s.loginRateLimitMax
	}
	return loginRateLimitMax
}

// checkLoginRateLimit records this attempt and reports whether the caller
// may proceed, writing the refusal itself when it does not.
//
// Keyed on clientIP, whose own comment already says what that buys and what
// it does not: X-Forwarded-For is client-controlled unless a trusted proxy
// rewrites it, so a caller in front of nothing but this process can spoof a
// fresh key on every request and this throttle does not see them. Behind a
// proxy that sets it honestly -- the shape docs/ARCHITECTURE.md already
// draws, with rate limiting as an edge concern -- it is a real per-source
// bound. Either way it is one more layer, not a claim that credential
// guessing is solved here.
//
// Fails open on a store error: a rate limiter that fails closed on a
// database hiccup turns a transient outage into a lockout for every
// legitimate sign-in, which is a worse outcome than a few unthrottled
// requests during that same outage.
func (s *Server) checkLoginRateLimit(w http.ResponseWriter, r *http.Request) bool {
	key := "session:" + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, s.loginRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("login rate limit check failed; allowing the request", "err", err)
		return true
	}

	if attempts > s.loginRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.loginRateLimitWindowFor().Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many attempts; try again later")
		s.log.Warn("login rate limited", "ip", clientIP(r), "attempts", attempts,
			"request_id", RequestIDFrom(r.Context()))
		return false
	}
	return true
}
