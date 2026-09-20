package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
)

// SessionCookie is the console's credential.
//
// httpOnly, so script cannot read it. The console displays incident data that
// includes file paths an attacker may influence, and a token readable from
// JavaScript is a token any injected script can take.
const SessionCookie = "dlp_session"

type createSessionRequest struct {
	// Token is whatever the configured verifier accepts. Today that is the
	// development token; with OIDC it becomes the identity provider's token,
	// and this endpoint is unchanged.
	Token string `json:"token"`
}

type sessionResponse struct {
	UserID          string    `json:"user_id"`
	TenantID        string    `json:"tenant_id"`
	Email           string    `json:"email"`
	Role            string    `json:"role"`
	MayViewEvidence bool      `json:"may_view_evidence"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// handleCreateSession exchanges a verified credential for a session cookie.
func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if !s.checkLoginRateLimit(w, r) {
		return
	}

	var req createSessionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	principal, err := s.auth.Verify(r.Context(), req.Token)
	if err != nil || !principal.Valid() {
		s.log.Debug("session creation failed", "err", err, "request_id", RequestIDFrom(r.Context()))
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	now := time.Now()
	session, token, err := s.db.CreateSession(r.Context(), principal.TenantID, principal.UserID,
		r.UserAgent(), clientIP(r), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  session.ExpiresAt,
		HttpOnly: true,
		// Lax rather than Strict: Strict would drop the cookie when an analyst
		// follows a link to an incident from an email or a chat message, which
		// is exactly how incidents get triaged.
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	writeJSON(w, r, http.StatusCreated, sessionResponse{
		UserID: principal.UserID.String(), TenantID: principal.TenantID.String(),
		Email: principal.Email, Role: principal.Role,
		MayViewEvidence: principal.MayViewEvidence, ExpiresAt: session.ExpiresAt,
	})
}

// handleGetSession reports who the caller is, so a reloaded console can restore
// its state without a second login.
func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	writeJSON(w, r, http.StatusOK, sessionResponse{
		UserID: p.UserID.String(), TenantID: p.TenantID.String(),
		Email: p.Email, Role: p.Role, MayViewEvidence: p.MayViewEvidence,
	})
}

// handleDeleteSession signs the caller out.
func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	if p, err := tenancy.FromContext(r.Context()); err == nil && p.SessionID != uuid.Nil {
		if err := s.db.RevokeSession(r.Context(), p.TenantID, p.SessionID, time.Now()); err != nil {
			s.log.Warn("could not revoke session", "err", err)
		}
	}

	// Clear the cookie regardless. A sign-out that leaves the cookie in place
	// because the database was briefly unavailable is a sign-out that did not
	// happen, from the user's point of view.
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	writeJSON(w, r, http.StatusOK, map[string]any{"signed_out": true})
}

// sessionFromRequest resolves the cookie, if there is one.
func (s *Server) sessionFromRequest(r *http.Request) (store.SessionPrincipal, bool) {
	cookie, err := r.Cookie(SessionCookie)
	if err != nil || cookie.Value == "" {
		return store.SessionPrincipal{}, false
	}

	principal, err := s.db.LookupSession(r.Context(), cookie.Value, time.Now())
	if err != nil {
		if !errors.Is(err, store.ErrSessionInvalid) {
			s.log.Error("session lookup failed", "err", err)
		}
		return store.SessionPrincipal{}, false
	}
	return principal, true
}

// clientIP is best effort and is recorded for the session list, never for
// authorisation. X-Forwarded-For is client-controlled unless a trusted proxy
// rewrites it, so nothing may depend on it being true.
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
