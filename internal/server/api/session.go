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
	// AccountState is attached on GET /api/v1/session only, from what the
	// middleware already loaded, so a reloaded console learns the account's
	// standing in the same round trip it learns who it is.
	AccountState *tenancy.State `json:"account_state,omitempty"`
	// BreakGlass marks a session issued through the SSO recovery code.
	BreakGlass bool `json:"break_glass,omitempty"`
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
	if msg, refused := s.signInRefused(r.Context(), principal.TenantID, principal.Role); refused {
		writeError(w, r, http.StatusForbidden, msg)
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
	resp := sessionResponse{
		UserID: p.UserID.String(), TenantID: p.TenantID.String(),
		Email: p.Email, Role: p.Role, MayViewEvidence: p.MayViewEvidence,
		BreakGlass: p.BreakGlass,
	}
	if state, ok := tenancy.AccountStateFromContext(r.Context()); ok {
		resp.AccountState = &state
	}
	writeJSON(w, r, http.StatusOK, resp)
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

type sessionListEntry struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	UserAgent  string    `json:"user_agent,omitempty"`
	IP         string    `json:"ip,omitempty"`
	// Current marks the session this request itself authenticated with, the
	// one "Sign out" (handleDeleteSession) already targets -- so the console
	// can point a user at that existing control instead of offering the
	// scoped revoke below on a session that is not a stale one to hunt down.
	Current bool `json:"current"`
}

// handleListSessions returns the caller's own still-valid sessions, most
// recently created first -- the fact answering "am I also signed in
// somewhere I don't recognise" -- never another user's, even one in the
// same tenant. No role gate: a user managing their own sessions is a
// self-service read of their own history, the same standing
// handleListMyEvents already has for the events one user caused.
func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}

	sessions, err := s.db.ListSessions(r.Context(), p.TenantID, p.UserID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	out := make([]sessionListEntry, len(sessions))
	for i, sess := range sessions {
		out[i] = sessionListEntry{
			ID: sess.ID.String(), CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt,
			LastSeenAt: sess.LastSeenAt, UserAgent: sess.UserAgent, IP: sess.IP,
			Current: sess.ID == p.SessionID,
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sessions": out})
}

// handleRevokeSession ends one of the caller's own other sessions -- "sign
// out that one on the shared machine" without touching this one. The
// current session has its own path (handleDeleteSession, which also clears
// the cookie); refused here rather than silently signing the caller out of
// the very request making the call.
func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed session id")
		return
	}
	if id == p.SessionID {
		writeError(w, r, http.StatusBadRequest,
			"use sign-out to end the session you are using right now")
		return
	}

	if err := s.db.RevokeUserSession(r.Context(), p.TenantID, p.UserID, id, time.Now()); err != nil {
		if errors.Is(err, store.ErrSessionInvalid) {
			writeError(w, r, http.StatusNotFound, "session not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "session.revoke", "session", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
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
