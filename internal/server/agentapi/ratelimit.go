package agentapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Throttling POST /api/agent/v1/enroll.
//
// server.go's maxBodyBytes comment used to say an in-process limiter here
// "gives a number that means nothing" across N replicas, and left the
// per-IP bound to infrastructure outside this repository. That reasoning
// no longer holds: internal/server/store/ratelimit.go's fixed-window
// counter is a row in Postgres, not process memory, so every replica
// shares the same count for the same key -- exactly what
// internal/server/api/ratelimit.go already relies on for
// POST /api/v1/session. This is that same counter, reused rather than
// reinvented, closing the one gap docs/features/13-production-readiness-
// operations.md's "Rate limiting" entry named by name.
//
// enrollRateLimitWindow and enrollRateLimitMax are generous on purpose:
// this throttles brute force against the enrollment token, not a fleet's
// ordinary bulk-enrollment day, and a limit that trips during a real
// rollout is a limit that gets disabled at the first support ticket.
const (
	enrollRateLimitWindow = 5 * time.Minute
	enrollRateLimitMax    = 30
)

// SetEnrollRateLimit overrides the throttle on POST /api/agent/v1/enroll,
// the same override pattern api.Server.SetLoginRateLimit gives tests --
// without it, exercising the "over the limit" path costs every test
// enrollRateLimitMax real attempts.
func (s *Server) SetEnrollRateLimit(window time.Duration, max int) {
	if window > 0 {
		s.enrollRateLimitWindow = window
	}
	if max > 0 {
		s.enrollRateLimitMax = max
	}
}

func (s *Server) enrollRateLimitWindowFor() time.Duration {
	if s.enrollRateLimitWindow > 0 {
		return s.enrollRateLimitWindow
	}
	return enrollRateLimitWindow
}

func (s *Server) enrollRateLimitMaxFor() int {
	if s.enrollRateLimitMax > 0 {
		return s.enrollRateLimitMax
	}
	return enrollRateLimitMax
}

// checkEnrollRateLimit records this attempt and reports whether the caller
// may proceed, writing the refusal itself when it does not.
//
// Keyed on clientIP, with the same honest limit api.Server's login throttle
// states: X-Forwarded-For is client-controlled unless a trusted proxy
// rewrites it, so a caller in front of nothing but this listener can spoof
// a fresh key on every request. Behind a proxy that sets it honestly, it is
// a real per-source bound -- one more layer, not a claim that guessing an
// enrollment token is solved here.
//
// Fails open on a store error, for the same reason the login throttle
// does: a rate limiter that fails closed on a database hiccup turns a
// transient outage into every agent in the fleet failing to enroll, which
// is a worse outcome than a few unthrottled requests during that outage.
func (s *Server) checkEnrollRateLimit(w http.ResponseWriter, r *http.Request) bool {
	key := "enroll:" + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, s.enrollRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("enroll rate limit check failed; allowing the request", "err", err)
		return true
	}

	if attempts > s.enrollRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.enrollRateLimitWindowFor().Seconds())))
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		s.log.Warn("enroll rate limited", "ip", clientIP(r), "attempts", attempts)
		return false
	}
	return true
}

// clientIP mirrors api.clientIP: the two packages are separate listeners
// with no shared internal package to put one copy in, and the logic is
// twelve lines neither is worth a new package for.
func clientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		if first, _, ok := strings.Cut(forwarded, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(forwarded)
	}
	host, _, found := strings.Cut(r.RemoteAddr, ":")
	if !found {
		return r.RemoteAddr
	}
	return host
}
