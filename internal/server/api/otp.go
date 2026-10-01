package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
)

// A third way to sign in, alongside SSO and the development token: a code
// emailed to an address that is already a user's, for a deployment that
// wants a fallback when SSO is unavailable or not yet configured. It never
// creates an account -- see sendOTPIfEligible.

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
	slug := strings.TrimSpace(req.Tenant)
	if slug == "" {
		if sole, err := s.db.SoleTenantSlug(r.Context()); err == nil {
			slug = sole
		}
	}
	if email == "" || slug == "" {
		writeError(w, r, http.StatusBadRequest, "tenant and email are required")
		return
	}

	s.sendOTPIfEligible(r.Context(), slug, email)

	writeJSON(w, r, http.StatusOK, map[string]any{
		"sent": true,
	})
}

// sendOTPIfEligible looks the address up and, only if it resolves to a real,
// enabled user, issues and emails a code. Every failure here -- no such
// user, mail could not be sent -- is swallowed rather than surfaced to the
// caller, by design: see handleRequestOTP.
func (s *Server) sendOTPIfEligible(ctx context.Context, slug, email string) {
	user, err := s.db.FindUser(ctx, slug, email)
	if err != nil {
		return
	}

	code, err := randomOTPCode()
	if err != nil {
		s.log.Error("could not generate a one-time code", "err", err)
		return
	}
	if err := s.db.CreateOTP(ctx, user.TenantID, user.ID, hashOTPCode(code), time.Now()); err != nil {
		s.log.Error("could not store a one-time code", "err", err, "tenant", user.TenantID)
		return
	}

	body := fmt.Sprintf(
		"Your Dataspace DLP sign-in code is %s.\n\n"+
			"It expires in %d minutes. If you did not request this, you can ignore this email.",
		code, int(store.OTPLifetime.Minutes()))
	if err := s.mailer.Send(ctx, email, "Your Dataspace DLP sign-in code", body); err != nil {
		s.log.Warn("could not send a one-time code", "err", err, "tenant", user.TenantID)
	}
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
	slug := strings.TrimSpace(req.Tenant)
	if slug == "" {
		if sole, err := s.db.SoleTenantSlug(r.Context()); err == nil {
			slug = sole
		}
	}
	code := strings.TrimSpace(req.Code)
	if email == "" || slug == "" || code == "" {
		writeError(w, r, http.StatusBadRequest, "tenant, email and code are required")
		return
	}

	user, err := s.db.FindUser(r.Context(), slug, email)
	if err != nil {
		// The same outcome a wrong code gets. An attacker probing emails
		// against this endpoint must not be able to tell an unknown address
		// from a known one with the wrong code typed in.
		writeError(w, r, http.StatusUnauthorized, "invalid code")
		return
	}

	if err := s.db.VerifyOTP(r.Context(), user.TenantID, user.ID, hashOTPCode(code), time.Now()); err != nil {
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

	now := time.Now()
	session, token, err := s.db.CreateSession(r.Context(), user.TenantID, user.ID, r.UserAgent(), clientIP(r), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.log.Info("signed in via email code", "email", user.Email, "tenant", user.TenantID, "role", user.Role)

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  session.ExpiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	writeJSON(w, r, http.StatusCreated, sessionResponse{
		UserID: user.ID.String(), TenantID: user.TenantID.String(),
		Email: user.Email, Role: user.Role,
		MayViewEvidence: user.MayViewEvidence, ExpiresAt: session.ExpiresAt,
	})
}

// checkOTPRateLimit is checkLoginRateLimit's shape, reused for both OTP
// endpoints with their own key prefix, window and limit: requesting codes
// and guessing one are different risks (mailbombing an address versus
// brute-forcing a 6-digit code) and get independent budgets.
func (s *Server) checkOTPRateLimit(w http.ResponseWriter, r *http.Request, prefix string, window time.Duration, max int) bool {
	key := prefix + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, window, time.Now())
	if err != nil {
		s.log.Warn("otp rate limit check failed; allowing the request", "err", err)
		return true
	}
	if attempts > max {
		w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	}
	return true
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
