package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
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

// Throttling every other authenticated console endpoint.
//
// docs/features/13-production-readiness-operations.md's "Rate limiting"
// entry named this gap explicitly: POST /api/v1/session, the email-OTP
// pair, and the two OIDC endpoints each got their own throttle, and
// "every other console endpoint" -- events, incidents, policies, devices,
// audit, and everything else authenticate reaches -- had none at all.
//
// apiRateLimitWindow and apiRateLimitMax are generous for the same reason
// loginRateLimitMax is: this bounds a runaway client or a stolen credential
// being hammered through the API, not ordinary interactive use. The
// busiest page polls every 10 seconds (Approvals.tsx), and navigating
// between pages or opening several tabs can fire a burst of requests at
// once -- 600 calls per minute is roughly 10 a second sustained, far above
// what any legitimate console session produces, and still low enough to
// matter against a script making one call per connection.
const (
	apiRateLimitWindow = time.Minute
	apiRateLimitMax    = 600
)

// SetAPIRateLimit overrides the throttle shared by every authenticated
// endpoint, the same override pattern SetLoginRateLimit gives tests --
// without it, exercising the "over the limit" path costs every test
// apiRateLimitMax real requests.
func (s *Server) SetAPIRateLimit(window time.Duration, max int) {
	if window > 0 {
		s.apiRateLimitWindow = window
	}
	if max > 0 {
		s.apiRateLimitMax = max
	}
}

func (s *Server) apiRateLimitWindowFor() time.Duration {
	if s.apiRateLimitWindow > 0 {
		return s.apiRateLimitWindow
	}
	return apiRateLimitWindow
}

func (s *Server) apiRateLimitMaxFor() int {
	if s.apiRateLimitMax > 0 {
		return s.apiRateLimitMax
	}
	return apiRateLimitMax
}

// checkAPIRateLimit records this call against the caller's own budget and
// reports whether it may proceed, writing the refusal itself when it does
// not.
//
// Keyed on the principal's user id, not its session or service-account
// token id: every session or token a caller holds draws from the same
// budget, the same "one caller, one bucket" choice checkLoginRateLimit
// makes for a client IP. Runs after authenticate has already resolved a
// valid principal, so unauthenticated traffic never reaches this check or
// consumes a key -- there is no way to burn someone else's budget without
// their credential.
//
// Fails open on a store error, for the same reason checkLoginRateLimit
// does: a rate limiter that fails closed on a database hiccup turns a
// transient outage into a lockout for every signed-in user, which is worse
// than a few unthrottled requests during that same outage.
func (s *Server) checkAPIRateLimit(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	key := "api:" + p.UserID.String()
	count, err := s.db.RecordLoginAttempt(r.Context(), key, s.apiRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("api rate limit check failed; allowing the request", "err", err)
		return true
	}

	if count > s.apiRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.apiRateLimitWindowFor().Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many requests; try again later")
		s.log.Warn("api rate limited", "user_id", p.UserID, "tenant_id", p.TenantID,
			"attempts", count, "request_id", RequestIDFrom(r.Context()))
		return false
	}
	return true
}

// Throttling POST /api/v1/mail/check.
//
// The Outlook add-in's token is in the manifest every mailbox loads, so it is
// not a secret from the tenant's own staff: anyone can lift it and post
// checks, and each one that matches a policy records an event. The service's
// per-tenant concurrency cap (mailcheck.MaxConcurrentPerTenant) bounds how
// hard that makes the server scan at once; this bounds how many checks -- and
// so how many recorded events -- the token yields over time.
//
// Keyed on the token, which is one per tenant: the budget is the whole
// tenant's mail, every mailbox together, so it is set for a large
// organisation's busiest minute rather than one person's. Over it, the add-in
// is answered 429 and, like every other failure, lets the message go
// (docs/deploy/outlook-addin.md, "Failing open").
const (
	mailRateLimitWindow = time.Minute
	mailRateLimitMax    = 3000
)

// SetMailCheckRateLimit overrides the throttle on POST /api/v1/mail/check, the
// same override pattern SetAPIRateLimit gives tests.
func (s *Server) SetMailCheckRateLimit(window time.Duration, max int) {
	if window > 0 {
		s.mailRateLimitWindow = window
	}
	if max > 0 {
		s.mailRateLimitMax = max
	}
}

func (s *Server) mailRateLimitWindowFor() time.Duration {
	if s.mailRateLimitWindow > 0 {
		return s.mailRateLimitWindow
	}
	return mailRateLimitWindow
}

func (s *Server) mailRateLimitMaxFor() int {
	if s.mailRateLimitMax > 0 {
		return s.mailRateLimitMax
	}
	return mailRateLimitMax
}

// checkMailRateLimit records this check against the add-in token's budget and
// reports whether it may proceed, writing the refusal itself when it does
// not. Runs only after the token is found, so a caller without one consumes
// nothing. Fails open on a store error, as checkAPIRateLimit does.
func (s *Server) checkMailRateLimit(w http.ResponseWriter, r *http.Request, tokenID, tenantID uuid.UUID) bool {
	count, err := s.db.RecordLoginAttempt(r.Context(), "mail:"+tokenID.String(), s.mailRateLimitWindowFor(), time.Now())
	if err != nil {
		s.log.Warn("mail check rate limit failed; allowing the request", "err", err)
		return true
	}
	if count > s.mailRateLimitMaxFor() {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.mailRateLimitWindowFor().Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many checks; try again later")
		s.log.Warn("mail check rate limited", "tenant_id", tenantID, "token_id", tokenID,
			"attempts", count, "request_id", RequestIDFrom(r.Context()))
		return false
	}
	return true
}
