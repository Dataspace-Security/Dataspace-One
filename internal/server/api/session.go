package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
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
	UserID          string `json:"user_id"`
	TenantID        string `json:"tenant_id"`
	Email           string `json:"email"`
	Role            string `json:"role"`
	MayViewEvidence bool   `json:"may_view_evidence"`
	// ExpiresAt is when the session ends. Omitted for a caller with no
	// session (a bearer credential): a zero time serialises as year 1, which
	// reads as "expired two thousand years ago" rather than "not applicable".
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// AccountState is attached on GET /api/v1/session only, from what the
	// middleware already loaded, so a reloaded console learns the account's
	// standing in the same round trip it learns who it is.
	AccountState *tenancy.State `json:"account_state,omitempty"`
	// BreakGlass marks a session issued through the SSO recovery code.
	BreakGlass bool `json:"break_glass,omitempty"`
	// Partner marks a partner user's session (PRD 45): the console shows a
	// banner naming the partner while its staff work in this workspace.
	Partner bool `json:"partner,omitempty"`
	// RecoveryCodeConsumed and Next are set by POST /api/v1/auth/recovery
	// only: the code that just signed this person in is spent, and Next
	// says what mints another.
	RecoveryCodeConsumed bool   `json:"recovery_code_consumed,omitempty"`
	Next                 string `json:"next,omitempty"`

	// How the session was signed in, its second-factor standing, the
	// workspace's idle timeout, and how long a proven factor still counts
	// for step-up -- what the console's MFA gate, idle warning and step-up
	// prompt read (identity.go, stepup.go). Absent for a bearer credential.
	AuthMethod         string     `json:"auth_method,omitempty"`
	MFA                *mfaState  `json:"mfa,omitempty"`
	IdleTimeoutSeconds int        `json:"idle_timeout_seconds,omitempty"`
	StepUpUntil        *time.Time `json:"step_up_until,omitempty"`
}

// issueSession is the tail every sign-in path shares: refuse a non-owner
// of a suspended workspace and an address outside the allow-list, mint the
// session recording how it was signed in, and set the cookie. A refusal is
// written as a redirect back to the sign-in page for the browser-navigation
// flows (OIDC, SAML) and as JSON for the rest.
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, user store.User, opt store.SessionOptions, redirect bool) (store.Session, bool) {
	refuse := func(status int, msg string) {
		if redirect {
			s.failSignIn(w, r, msg)
			return
		}
		writeError(w, r, status, msg)
	}
	uid := user.ID
	if msg, refused := s.signInRefused(r.Context(), user.TenantID, user.Role); refused {
		s.recordSignIn(r, signInRecord{TenantID: user.TenantID, UserID: &uid, Email: user.Email,
			Method: opt.AuthMethod, Result: store.SignInRefused, Reason: "workspace refused sign-in"})
		refuse(http.StatusForbidden, msg)
		return store.Session{}, false
	}
	if s.signInIPRefused(r, user.TenantID, user.ID, user.Email) {
		s.recordSignIn(r, signInRecord{TenantID: user.TenantID, UserID: &uid, Email: user.Email,
			Method: opt.AuthMethod, Result: store.SignInRefused, Reason: "address not on the IP allow-list"})
		refuse(http.StatusForbidden, signInIPRefusedMessage)
		return store.Session{}, false
	}
	session, token, err := s.db.CreateSessionWith(r.Context(), user.TenantID, user.ID,
		r.UserAgent(), clientIP(r), time.Now(), opt)
	if err != nil {
		if redirect {
			s.log.Error("could not create a session", "err", err)
			s.failSignIn(w, r, "Sign-in could not be completed.")
		} else {
			s.fail(w, r, err)
		}
		return store.Session{}, false
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  session.ExpiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})
	// The sign-in history (0531): every session minted, whatever proved who
	// the person is, with the second factor when the sign-in carried one.
	sid := session.ID
	s.recordSignIn(r, signInRecord{TenantID: user.TenantID, UserID: &uid, Email: user.Email,
		Method: opt.AuthMethod, Result: store.SignInSuccess, SessionID: &sid, MFAMethod: opt.MFAMethod})
	return session, true
}

// idpMFAMethod is the mfa_method a sign-in through an identity provider
// records: "idp" when the provider asserted a second factor (amr/acr on
// OIDC, the authentication context on SAML) and the workspace accepts the
// provider's word for it, otherwise none.
func (s *Server) idpMFAMethod(r *http.Request, tenantID uuid.UUID, asserted bool) string {
	if !asserted {
		return ""
	}
	settings, err := s.db.IdentitySettingsFor(r.Context(), tenantID)
	if err != nil || !settings.AcceptIdPMFA {
		return ""
	}
	return store.MFAMethodIdP
}

// writeSignedIn answers a JSON sign-in with who the person is and their
// second-factor standing, so the console knows at once whether to show the
// enrolment or verification step.
func (s *Server) writeSignedIn(w http.ResponseWriter, r *http.Request, user store.User, session store.Session, status int) {
	resp := sessionResponse{
		UserID: user.ID.String(), TenantID: user.TenantID.String(),
		Email: user.Email, Role: user.Role,
		MayViewEvidence: user.MayViewEvidence, ExpiresAt: session.ExpiresAt,
		AuthMethod: session.AuthMethod,
	}
	s.attachIdentity(r, &resp, user.TenantID, user.ID, user.Role, session.MFAAt, session.MFAMethod)
	writeJSON(w, r, status, resp)
}

// attachIdentity fills the identity fields of a session response. Best
// effort: a read failure leaves them out rather than failing a sign-in that
// already happened; the console re-reads GET /api/v1/session.
func (s *Server) attachIdentity(r *http.Request, resp *sessionResponse, tenantID, userID uuid.UUID, role string, mfaAt *time.Time, method string) {
	st, err := s.mfaStateFor(r.Context(), tenantID, userID, role, mfaAt, method)
	if err != nil {
		s.log.Warn("second-factor state unavailable", "err", err, "tenant", tenantID)
		return
	}
	resp.MFA = &st
	if settings, err := s.db.IdentitySettingsFor(r.Context(), tenantID); err == nil {
		resp.IdleTimeoutSeconds = settings.IdleTimeoutMinutes * 60
	}
	if mfaAt != nil {
		resp.StepUpUntil = stepUpUntil(tenancy.Principal{MFAAt: mfaAt}, time.Now())
	}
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
	// The cookie is SameSite=Lax rather than Strict (issueSession): Strict
	// would drop it when an analyst follows a link to an incident from an
	// email or a chat message, which is exactly how incidents get triaged.
	user := store.User{
		ID: principal.UserID, TenantID: principal.TenantID, Email: principal.Email,
		Role: principal.Role, MayViewEvidence: principal.MayViewEvidence,
	}
	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodToken}, false)
	if !ok {
		return
	}
	s.writeSignedIn(w, r, user, session, http.StatusCreated)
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
		BreakGlass: p.BreakGlass, Partner: p.Partner, ExpiresAt: p.SessionExpiresAt,
	}
	if state, ok := tenancy.AccountStateFromContext(r.Context()); ok {
		resp.AccountState = &state
	}
	if p.SessionID != uuid.Nil {
		resp.AuthMethod = p.AuthMethod
		s.attachIdentity(r, &resp, p.TenantID, p.UserID, p.Role, p.MFAAt, p.MFAMethod)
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
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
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
	if r.URL.Query().Get("all") == "1" {
		s.listTenantSessions(w, r, p)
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
	if p.IsAdmin() {
		// Owners and admins end any session in the workspace (identity.go).
		s.revokeAnySession(w, r, p, id)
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

// handleRevokeOtherSessions ends every session the caller holds except the
// one making this request: "sign out all other sessions", for when a person
// finds a session they don't recognise in their own list. Self-service, no
// role gate, the same standing as handleRevokeSession on one's own sessions.
//
// POST /api/v1/sessions/revoke-others
func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	ended, err := s.db.RevokeOtherSessions(r.Context(), p.TenantID, p.UserID, p.SessionID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "session.revoke_others", "user", p.UserID.String(), map[string]any{
		"sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true, "sessions_ended": ended})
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

// clientIP lives in clientip.go: best effort, recorded for the session list
// and used to key the per-source throttles, never for authorisation.
