package agentapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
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
	return s.checkRateLimit(w, r, "enroll:"+clientIP(r))
}

// checkRecoverRateLimit throttles POST /api/agent/v1/certificate/recover.
//
// Two things are counted, and they are different on purpose. Tries from one
// address count against "recover:"+address, apart from enrolment's bucket so a
// flood of recoveries cannot spend what a real enrolment day needs; that is a
// load limit, as spoofable as clientIP is.
//
// Certificates issued by recovery count against the certificate, and only
// once issued (see recordRecovery). Counting tries there would let anyone who
// had merely seen a device's certificate -- it is not a secret -- fill its
// bucket with bad requests and keep the real device from recovering. Only
// someone holding the key can succeed, so only they can spend it, and it
// bounds how many certificates a key can have issued in a window however many
// addresses it asks from. Guessing a signature needs no throttle: it cannot be
// guessed.
func (s *Server) checkRecoverRateLimit(w http.ResponseWriter, r *http.Request, certDER []byte) bool {
	if !s.checkRateLimit(w, r, "recover:"+clientIP(r)) {
		return false
	}
	used, err := s.db.RateLimitUsage(r.Context(), recoverCertKey(certDER), s.enrollRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("rate limit check failed; allowing the request", "err", err)
		return true
	}
	if used >= s.enrollRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.enrollRateLimitWindowFor().Seconds())))
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		s.log.Warn("recovery rate limited for one certificate", "issued", used)
		return false
	}
	return true
}

// recordRecovery counts one certificate issued to this certificate's key.
func (s *Server) recordRecovery(r *http.Request, certDER []byte) {
	if _, err := s.db.RecordLoginAttempt(r.Context(), recoverCertKey(certDER), s.enrollRateLimitWindowFor(), time.Now()); err != nil {
		s.log.Warn("could not record a recovery against its certificate", "err", err)
	}
}

func recoverCertKey(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return "recover-cert:" + hex.EncodeToString(sum[:])
}

func (s *Server) checkRateLimit(w http.ResponseWriter, r *http.Request, key string) bool {
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, s.enrollRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("rate limit check failed; allowing the request", "err", err)
		return true
	}

	if attempts > s.enrollRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.enrollRateLimitWindowFor().Seconds())))
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		s.log.Warn("rate limited", "ip", clientIP(r), "attempts", attempts)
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
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
