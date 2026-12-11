package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A third way to sign in, alongside SSO and the development token: a code
// emailed to an address that is already a user's, for a deployment that
// wants a fallback when SSO is unavailable or not yet configured. The one
// account it creates is an invited one -- see sendOTPIfEligible and
// invitations.go.

const (
	otpRequestRateLimitWindow = 5 * time.Minute
	otpRequestRateLimitMax    = 5
	// otpVerifyRateLimitMax is tighter than the login endpoint's: a 6-digit
	// code has a million possibilities, and store.MaxOTPAttempts already caps
	// guesses against one issued code at 5. This is the second, independent
	// layer -- a per-source bound so requesting fresh codes is not a way
	// around the first one.
	otpVerifyRateLimitWindow = 15 * time.Minute
	otpVerifyRateLimitMax    = 10
)

type otpRequestBody struct {
	Tenant string `json:"tenant"`
	Email  string `json:"email"`
}

// ssoRequiredRefused answers a code request or verification the workspace
// has closed off by turning on SSO-required sign-in. It runs before any
// look-up, and returns the same body for every address: like the rest of
// these endpoints it must stay an oracle about the address, and the setting
// itself names the workspace, so a tenant-level 403 cannot confirm anything
// a stranger did not already know from typing the name on the sign-in page.
//
// Two things keep the door open on purpose: a break-glass owner has opened
// the fallback window (the OTPFallbackUntil on the tenant row) because SSO
// is broken, and the owner recovery code signs in through its own
// endpoints, not these. The code is what people use when SSO is down, so
// the setting that closes it must not close the escape hatch.
func (s *Server) ssoRequiredRefused(ctx context.Context, w http.ResponseWriter, r *http.Request, slug string) bool {
	if !s.ssoRequired(ctx, slug) {
		return false
	}
	writeErrorCode(w, r, http.StatusForbidden, "sso_required",
		"Email-code sign-in is turned off for this workspace. Sign in with single sign-on, or use the owner recovery code.",
		nil)
	return true
}

// ssoRequired reports whether a workspace accepts only single sign-on now
// (its break-glass code window, when open, lets codes through).
func (s *Server) ssoRequired(ctx context.Context, slug string) bool {
	if slug == "" {
		return false
	}
	_, settings, err := s.db.IdentitySettingsBySlug(ctx, slug)
	if err == nil && settings.SSORequired {
		if acc, accErr := s.db.TenantAccountBySlug(ctx, slug); accErr == nil &&
			acc.OTPFallbackUntil != nil && acc.OTPFallbackUntil.After(time.Now()) {
			// The break-glass fallback window is open; the code is the way
			// the whole workspace signs in while SSO is down.
			return false
		}
		return true
	}
	return false
}

// handleRequestOTP emails a one-time sign-in code, if the address belongs to
// an existing, enabled user in the named tenant.
//
// The response is identical whichever way that turns out. This endpoint is
// unauthenticated and reachable by anyone, so it must not become a way to
// learn whether an address has an account -- the same discipline
// handleAuthMethods applies to whether a tenant exists at all.
func (s *Server) handleRequestOTP(w http.ResponseWriter, r *http.Request) {
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "email sign-in is not configured")
		return
	}
	if !s.checkOTPRateLimit(w, r, "otp-request:", otpRequestRateLimitWindow, otpRequestRateLimitMax) {
		return
	}

	var req otpRequestBody
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	slug := s.signInSlug(r.Context(), req.Tenant)
	if email != "" && slug == "" && strings.TrimSpace(req.Tenant) == "" {
		// Email-first, with no workspace named and the domain verified to
		// none: the person's own account decides, and what to do is sent to
		// their mailbox, never shown here. Done after answering, so the
		// answer and its timing are the same for every address.
		base := s.consoleURL(r)
		go s.emailFirstSignIn(context.WithoutCancel(r.Context()), email, base)
		writeJSON(w, r, http.StatusOK, map[string]any{"sent": true})
		return
	}
	if email == "" || slug == "" {
		writeError(w, r, http.StatusBadRequest, "tenant and email are required")
		return
	}

	if s.ssoRequiredRefused(r.Context(), w, r, slug) {
		return
	}

	s.sendOTPIfEligible(r.Context(), slug, email)

	writeJSON(w, r, http.StatusOK, map[string]any{
		"sent": true,
	})
}

// emailFirstSignIn finds the workspaces an address belongs to and emails it
// what it needs (sign-in without naming a workspace):
//   - one workspace that takes email codes: a code, checked later without a
//     workspace name (handleVerifyOTP finds it);
//   - one workspace that requires single sign-on: a link that opens its sign-in;
//   - several: a link to each;
//   - none: nothing (logged).
//
// Nothing here reaches the caller, so the sign-in page cannot be used to
// learn whether an address has an account, or where.
func (s *Server) emailFirstSignIn(ctx context.Context, email, base string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	found, err := s.db.SignInWorkspacesForEmail(ctx, email, time.Now())
	if err != nil {
		s.log.Warn("email-first sign-in: workspace look-up failed", "err", err)
		return
	}
	link := func(slug string) string {
		return base + "?org=" + url.QueryEscape(slug) + "&email=" + url.QueryEscape(email)
	}
	switch {
	case len(found) == 0:
		s.log.Info("email-first sign-in for an address with no workspace", "email", email)
	case len(found) == 1 && !s.ssoRequired(ctx, found[0].Slug):
		s.sendOTPIfEligible(ctx, found[0].Slug, email)
	case len(found) == 1:
		body := fmt.Sprintf("Sign in to %s on DSS ONE with your organisation's single sign-on:\n\n%s\n\n"+
			"If you did not ask to sign in, you can ignore this email.", found[0].Name, link(found[0].Slug))
		if err := s.mailer.Send(ctx, email, "Sign in to DSS ONE", body); err != nil {
			s.log.Warn("could not send a sign-in link", "err", err, "email", email)
		}
	default:
		var b strings.Builder
		b.WriteString("This address belongs to more than one DSS ONE workspace. Choose the one to sign in to:\n\n")
		for _, w := range found {
			fmt.Fprintf(&b, "%s\n%s\n\n", w.Name, link(w.Slug))
		}
		b.WriteString("If you did not ask to sign in, you can ignore this email.")
		if err := s.mailer.Send(ctx, email, "Choose your DSS ONE workspace", b.String()); err != nil {
			s.log.Warn("could not send workspace links", "err", err, "email", email)
		}
	}
}

// sendOTPIfEligible looks the address up and, only if it resolves to a real,
// enabled user -- or to an open, unexpired invitation, the one case where
// an address with no account may sign in -- issues and emails a code. Every
// failure here -- no such user, mail could not be sent -- is swallowed
// rather than surfaced to the caller, by design: see handleRequestOTP.
func (s *Server) sendOTPIfEligible(ctx context.Context, slug, email string) {
	now := time.Now()
	var tenantID uuid.UUID
	// issue stores the hash against whichever of the two the address
	// resolved to; the rest of the path is the same for both.
	var issue func(hash []byte) error

	if user, err := s.db.FindUser(ctx, slug, email); err == nil {
		tenantID = user.TenantID
		issue = func(hash []byte) error { return s.db.CreateOTP(ctx, user.TenantID, user.ID, hash, now) }
	} else if inv, err := s.db.FindOpenInvitation(ctx, slug, email, now); err == nil {
		tenantID = inv.TenantID
		issue = func(hash []byte) error { return s.db.CreateInvitationOTP(ctx, inv.TenantID, inv.ID, hash, now) }
	} else {
		// No account and no open invitation: nothing to email, so the
		// request is answered "sent: true" like every other. The log line
		// is the only place the two ways a code can fail to arrive are told
		// apart -- "no one at this address" versus "the relay refused to
		// send" (the Warn below) -- and an operator chasing a "my code
		// never came" report needs exactly that distinction. It is not
		// shown to the caller, for the reason the caller is told nothing.
		s.log.Info("one-time code requested for an address with no account or open invitation", "tenant", slug, "email", email)
		return
	}

	code, err := randomOTPCode()
	if err != nil {
		s.log.Error("could not generate a one-time code", "err", err)
		return
	}
	if err := issue(hashOTPCode(code)); err != nil {
		s.log.Error("could not store a one-time code", "err", err, "tenant", tenantID)
		return
	}

	body := fmt.Sprintf(
		"Your DSS ONE sign-in code is %s.\n\n"+
			"It expires in %d minutes. If you did not request this, you can ignore this email.",
		code, int(store.OTPLifetime.Minutes()))
	if err := s.mailer.Send(ctx, email, "Your DSS ONE sign-in code", body); err != nil {
		s.log.Warn("could not send a one-time code", "err", err, "tenant", tenantID, "email", email)
		return
	}
	// The one line that says "a code left this building for this address at
	// this moment." Without it, a code that was mailed and still did not
	// arrive has no trace at all, and the operator cannot tell a relay
	// problem from a mailbox problem. The code itself is never logged --
	// it is a credential, and the line above already names the address the
	// credential was handed to.
	s.log.Info("one-time sign-in code emailed", "tenant", tenantID, "email", email, "expires_in", int(store.OTPLifetime.Minutes()))
}

type otpVerifyBody struct {
	Tenant string `json:"tenant"`
	Email  string `json:"email"`
	Code   string `json:"code"`
}

// handleVerifyOTP checks a code and, if it verifies, issues a session --
// the email-code equivalent of handleCreateSession and handleOIDCCallback.
func (s *Server) handleVerifyOTP(w http.ResponseWriter, r *http.Request) {
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "email sign-in is not configured")
		return
	}
	if !s.checkOTPRateLimit(w, r, "otp-verify:", otpVerifyRateLimitWindow, otpVerifyRateLimitMax) {
		return
	}

	var req otpVerifyBody
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	slug := s.signInSlug(r.Context(), req.Tenant)
	code := strings.TrimSpace(req.Code)
	if slug == "" && strings.TrimSpace(req.Tenant) == "" && email != "" {
		// A code requested without naming a workspace (emailFirstSignIn):
		// the workspace is the one the newest pending code for this address
		// was issued in. No pending code answers like a wrong one.
		pending, err := s.db.PendingCodeWorkspace(r.Context(), email, time.Now())
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "invalid code")
			return
		}
		slug = pending
	}
	if email == "" || slug == "" || code == "" {
		writeError(w, r, http.StatusBadRequest, "tenant, email and code are required")
		return
	}

	// A code the workspace turned off in the meantime must not sign in
	// either: the setting decides at verification, not at issue. The
	// refusal comes before any address look-up, so it answers the same for
	// every address, the same way the request endpoint does.
	if s.ssoRequiredRefused(r.Context(), w, r, slug) {
		return
	}

	now := time.Now()
	user, err := s.db.FindUser(r.Context(), slug, email)
	if err != nil {
		// No account: an open invitation is the one other thing a code can
		// have been issued against. Verifying it creates the account.
		inv, invErr := s.db.FindOpenInvitation(r.Context(), slug, email, now)
		if invErr != nil {
			// The same outcome a wrong code gets. An attacker probing emails
			// against this endpoint must not be able to tell an unknown
			// address from a known one with the wrong code typed in.
			writeError(w, r, http.StatusUnauthorized, "invalid code")
			return
		}
		if err := s.db.VerifyInvitationOTP(r.Context(), inv.TenantID, inv.ID, hashOTPCode(code), now); err != nil {
			if !errors.Is(err, store.ErrOTPInvalid) {
				s.fail(w, r, err)
				return
			}
			writeError(w, r, http.StatusUnauthorized, "invalid code")
			return
		}
		user, err = s.acceptInvitation(r, inv, now)
		if err != nil {
			if errors.Is(err, store.ErrInvitationNotOpen) {
				writeError(w, r, http.StatusUnauthorized, "invalid code")
				return
			}
			s.fail(w, r, err)
			return
		}
	} else if err := s.db.VerifyOTP(r.Context(), user.TenantID, user.ID, hashOTPCode(code), now); err != nil {
		if !errors.Is(err, store.ErrOTPInvalid) {
			s.fail(w, r, err)
			return
		}
		writeError(w, r, http.StatusUnauthorized, "invalid code")
		return
	}
	if msg, refused := s.signInRefused(r.Context(), user.TenantID, user.Role); refused {
		writeError(w, r, http.StatusForbidden, msg)
		return
	}
	// Typing the code proves the mailbox; that fact outlives the session and
	// is what lets this person reach their other workspaces (workspaces.go).
	if err := s.db.MarkEmailVerified(r.Context(), user.TenantID, user.ID, now); err != nil {
		s.fail(w, r, err)
		return
	}

	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodOTP}, false)
	if !ok {
		return
	}

	s.log.Info("signed in via email code", "email", user.Email, "tenant", user.TenantID, "role", user.Role)
	s.writeSignedIn(w, r, user, session, http.StatusCreated)
}

// checkOTPRateLimit is checkLoginRateLimit's shape, reused for both OTP
// endpoints with their own key prefix, window and limit: requesting codes
// and guessing one are different risks (mailbombing an address versus
// brute-forcing a 6-digit code) and get independent budgets.
func (s *Server) checkOTPRateLimit(w http.ResponseWriter, r *http.Request, prefix string, window time.Duration, max int) bool {
	return s.checkAttemptBudget(w, r, prefix+clientIP(r), window, max)
}

// checkAttemptBudget is checkOTPRateLimit for a key the caller has built
// itself -- a sign-up id, a (tenant, email) pair -- so a throttle can be
// counted against something a caller cannot rotate as freely as a header.
//
// It fails closed: these budgets bound guessing of a password, a one-time
// code or a second factor, and a budget that waves every attempt through
// while its counter is unreachable is no budget at all. A store error
// refuses the attempt with 503 and a short Retry-After.
func (s *Server) checkAttemptBudget(w http.ResponseWriter, r *http.Request, key string, window time.Duration, max int) bool {
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, window, time.Now())
	if err != nil {
		s.attemptBudgetUnavailable(w, r, err)
		return false
	}
	if attempts > max {
		w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	}
	return true
}

// attemptBudgetRetryAfter is the Retry-After sent when an attempt budget
// cannot be counted.
const attemptBudgetRetryAfter = 30 * time.Second

// attemptBudgetUnavailable refuses an attempt whose guess budget could not
// be counted (the store is unreachable). Used by every fail-closed budget.
func (s *Server) attemptBudgetUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Warn("attempt budget unavailable; refusing the attempt", "err", err,
		"request_id", RequestIDFrom(r.Context()))
	w.Header().Set("Retry-After", strconv.Itoa(int(attemptBudgetRetryAfter.Seconds())))
	writeError(w, r, http.StatusServiceUnavailable,
		"sign-in attempts cannot be counted right now, so this attempt was refused; try again shortly")
}

// randomOTPCode returns a six-digit numeric code, sampled with rejection so
// every one of the million possibilities is equally likely -- a plain
// modulo would bias the low end by the width of crypto/rand's own range
// divided unevenly by 1e6.
func randomOTPCode() (string, error) {
	const max = 1_000_000
	// The largest multiple of `max` that fits in a byte's worth of range
	// bounds the rejection loop to, on average, a little more than one draw.
	limit := (1 << 24 / max) * max
	for {
		var buf [3]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("otp: generate code: %w", err)
		}
		n := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		if n >= limit {
			continue
		}
		return fmt.Sprintf("%06d", n%max), nil
	}
}

func hashOTPCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
