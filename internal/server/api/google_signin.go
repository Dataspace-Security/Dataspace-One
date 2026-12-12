package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The shared "Sign in with Google" (user decision, 2026-11-29: "One shared
// Google button"). One Google OAuth client for the deployment, configured by
// the platform operator; each workspace opts in (Settings, Sign-in & SSO).
//
// What it may do, and what it may not:
//   - It signs a person in to an account that already exists: an active,
//     human member whose address matches Google's verified email, in a
//     workspace that turned the shared button on. It never creates an
//     account or a workspace.
//   - The account's own role applies, read from the database at sign-in.
//     Nothing about the Google sign-in raises it; the Owner/Admin
//     second-person rules are untouched because no role is ever written.
//   - It records no second factor. Google is not the workspace's identity
//     provider, so the workspace's accept_idp_mfa does not extend to it: an
//     MFA-required workspace still asks for the member's own authenticator
//     or passkey, and step-up still needs one.
//   - A workspace whose sso_required points at its own IdP refuses it,
//     unless that IdP is Google itself (then the workspace's own allowed
//     domains still apply).
//   - Off (no client id or secret configured) every sign-in route answers
//     404, as if it did not exist.

const (
	googleStateCookie  = "dlp_google"
	googleChoiceCookie = "dlp_google_choice"
	// googleCookiePath scopes both cookies to these routes only.
	googleCookiePath = "/api/v1/auth/google"
)

// googleNeutralRefusal is the one answer for every way a verified Google
// address can fail to reach a workspace: no account anywhere, an account in
// a workspace that has not allowed Google sign-in, one that requires its own
// SSO, or a suspended member. The same discipline as the email-first
// discovery and the email code: the page never says whether an account
// exists. The specific reason goes to the server log.
const googleNeutralRefusal = "Sign in with Google isn't available for this Google account. " +
	"Each workspace decides whether its members may use it; sign in with your work email instead."

// The same budgets as the workspace OIDC endpoints (oidc.go): the callback
// always costs a code exchange at Google.
const (
	googleChooseRateLimitWindow = 5 * time.Minute
	googleChooseRateLimitMax    = 20
)

func (s *Server) googleSignInRoutes() {
	s.mux.HandleFunc("GET /api/v1/auth/google", s.handleGoogleAvailable)
	s.mux.HandleFunc("GET /api/v1/auth/google/start", s.handleGoogleStart)
	s.mux.HandleFunc("GET /api/v1/auth/google/callback", s.handleGoogleCallback)
	s.mux.HandleFunc("GET /api/v1/auth/google/choices", s.handleGoogleChoices)
	s.mux.HandleFunc("POST /api/v1/auth/google/choose", s.handleGoogleChoose)
	s.mux.Handle("GET /api/v1/auth/google/setting", s.authenticated(s.handleGetGoogleSetting))
	s.mux.Handle("PUT /api/v1/auth/google/setting", s.authenticated(s.handlePutGoogleSetting))
}

// WithGoogleSignIn turns the shared Google sign-in on (nil leaves it off).
// Handlers read the field per request, so no route needs re-registering.
func (s *Server) WithGoogleSignIn(g *oidc.Google) *Server {
	s.google = g
	return s
}

// handleGoogleAvailable tells the sign-in page whether to show the button:
// 200 {"enabled": true} when the platform feature is configured, and 200
// {"enabled": false} when it is not -- not a 404, which every signed-out
// page load on such a deployment logged as a console error, and which
// monitors that alert on 4xx counted (FINAL4 admin, low). The flow's own
// routes still answer 404 with the feature off.
func (s *Server) handleGoogleAvailable(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{"enabled": s.google != nil})
}

func (s *Server) handleGoogleStart(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	if !s.checkOIDCRateLimit(w, r, "google-start:", oidcStartRateLimitWindow, oidcStartRateLimitMax) {
		return
	}
	result, err := s.google.Start(r.Context(), r.URL.Query().Get("redirect_to"))
	if err != nil {
		s.log.Error("could not start sign-in with google", "err", err)
		s.failSignIn(w, r, "Google could not be reached. Try again, or sign in with your work email.")
		return
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: googleStateCookie, Value: result.SealedState, Path: googleCookiePath,
		MaxAge:   int(oidc.AuthRequestLifetime.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	http.Redirect(w, r, result.AuthURL, http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	if !s.checkOIDCRateLimit(w, r, "google-callback:", oidcCallbackRateLimitWindow, oidcCallbackRateLimitMax) {
		return
	}
	// Cleared before anything else is written, whatever happens next, as the
	// workspace OIDC callback does.
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: googleStateCookie, Value: "", Path: googleCookiePath,
		MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	if idpError := r.URL.Query().Get("error"); idpError != "" {
		s.log.Info("google refused the sign-in", "error", idpError)
		s.failSignIn(w, r, "Google did not complete the sign-in.")
		return
	}
	cookie, err := r.Cookie(googleStateCookie)
	if err != nil || cookie.Value == "" {
		s.failSignIn(w, r, "This sign-in link has expired. Please try again.")
		return
	}
	identity, err := s.google.Complete(r.Context(), cookie.Value,
		r.URL.Query().Get("code"), r.URL.Query().Get("state"))
	if err != nil {
		s.log.Warn("sign-in with google failed", "err", err, "request_id", RequestIDFrom(r.Context()))
		s.failSignIn(w, r, "Sign-in with Google could not be completed.")
		return
	}

	eligible, err := s.googleEligible(r, identity.Email)
	if err != nil {
		s.log.Error("could not match a google sign-in to an account", "err", err)
		s.failSignIn(w, r, "Sign-in with Google could not be completed.")
		return
	}
	switch len(eligible) {
	case 0:
		s.failSignIn(w, r, googleNeutralRefusal)
		return
	case 1:
		if _, ok := s.googleSignInto(w, r, eligible[0], identity.Email, true, false); !ok {
			return
		}
		http.Redirect(w, r, identity.RedirectTo, http.StatusFound)
		return
	}

	ids := make([]string, 0, len(eligible))
	for _, c := range eligible {
		ids = append(ids, c.TenantID.String())
	}
	sealed, err := s.google.SealChoice(r.Context(), identity, ids)
	if err != nil {
		s.log.Error("could not seal a google workspace choice", "err", err)
		s.failSignIn(w, r, "Sign-in with Google could not be completed.")
		return
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: googleChoiceCookie, Value: sealed, Path: googleCookiePath,
		MaxAge:   int(oidc.GoogleChoiceLifetime.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	http.Redirect(w, r, "/?google_choose=1", http.StatusFound)
}

// googleEligible is every account the address may reach through the shared
// button, after the workspace rules. Each refusal is logged with its reason;
// none reaches the browser.
func (s *Server) googleEligible(r *http.Request, email string) ([]store.GoogleSignInCandidate, error) {
	candidates, err := s.db.GoogleSignInCandidates(r.Context(), email)
	if err != nil {
		return nil, err
	}
	var out []store.GoogleSignInCandidate
	for _, c := range candidates {
		if reason := googleRefusal(c, email); reason != "" {
			s.log.Info("sign-in with google refused for a workspace",
				"tenant", c.TenantID, "reason", reason, "request_id", RequestIDFrom(r.Context()))
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// googleRefusal is why the shared button may not sign this account in, or
// "" when it may.
func googleRefusal(c store.GoogleSignInCandidate, email string) string {
	switch {
	case !c.Allowed:
		return "workspace has not allowed sign in with google"
	case c.Disabled:
		return "member is suspended"
	case c.SSORequired && oidcProviderFor(c.OwnIssuer) != "google":
		return "workspace requires its own single sign-on"
	case c.SSORequired && !(store.OIDCConfig{AllowedDomains: c.OwnDomains}).DomainAllowed(email):
		return "address is outside the workspace's allowed sso domains"
	}
	return ""
}

// googleSignInto signs the candidate's account in: re-read inside its own
// workspace (role from the database, active, human), then the session tail
// every sign-in shares, then the auth.signin audit row.
func (s *Server) googleSignInto(w http.ResponseWriter, r *http.Request, c store.GoogleSignInCandidate, email string, redirect, chosen bool) (store.Session, bool) {
	user, err := s.db.GoogleSignInUser(r.Context(), c.TenantID, c.UserID)
	if err != nil || user.Disabled || user.IsServiceAccount || !strings.EqualFold(user.Email, email) {
		// No rows is the expected answer for an account removed mid-flow.
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("google sign-in account re-read failed", "tenant", c.TenantID, "err", err)
		}
		if redirect {
			s.failSignIn(w, r, googleNeutralRefusal)
		} else {
			writeError(w, r, http.StatusForbidden, googleNeutralRefusal)
		}
		return store.Session{}, false
	}
	// No MFAMethod: see the package comment above.
	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodGoogle}, redirect)
	if !ok {
		return store.Session{}, false
	}
	body, _ := json.Marshal(map[string]any{
		"method": store.AuthMethodGoogle, "role": user.Role, "chosen_from_several": chosen,
	})
	actor := user.ID
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: user.TenantID, ActorID: &actor, ActorEmail: user.Email, ActorRole: user.Role,
		Action: "auth.signin", TargetType: "session", TargetID: session.ID.String(), Detail: body,
		IP: clientIP(r), UserAgent: r.UserAgent(),
	}); err != nil {
		s.log.Error("audit entry lost: a google sign-in happened but its audit row was not written",
			"tenant", user.TenantID, "err", err)
	}
	s.log.Info("signed in via google", "tenant", user.TenantID, "role", user.Role)
	return session, true
}

// googleJSONRateLimit is the throttle for the chooser's two XHR calls.
func (s *Server) googleJSONRateLimit(w http.ResponseWriter, r *http.Request) bool {
	attempts, err := s.db.RecordLoginAttempt(r.Context(), "google-choose:"+clientIP(r), googleChooseRateLimitWindow, time.Now())
	if err != nil {
		s.log.Warn("google chooser rate limit check failed; allowing the request", "err", err)
		return true
	}
	if attempts > googleChooseRateLimitMax {
		w.Header().Set("Retry-After", strconv.Itoa(int(googleChooseRateLimitWindow.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Please wait a few minutes and try again.")
		return false
	}
	return true
}

// pendingChoice opens the chooser cookie and re-checks every workspace it
// lists against the rules as they stand now. It answers the refusal itself.
func (s *Server) pendingChoice(w http.ResponseWriter, r *http.Request) (oidc.GoogleChoice, []store.GoogleSignInCandidate, bool) {
	cookie, err := r.Cookie(googleChoiceCookie)
	if err != nil || cookie.Value == "" {
		writeError(w, r, http.StatusUnauthorized, "This sign-in has expired. Continue with Google again.")
		return oidc.GoogleChoice{}, nil, false
	}
	choice, err := s.google.OpenChoice(r.Context(), cookie.Value)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "This sign-in has expired. Continue with Google again.")
		return oidc.GoogleChoice{}, nil, false
	}
	eligible, err := s.googleEligible(r, choice.Email)
	if err != nil {
		s.fail(w, r, err)
		return oidc.GoogleChoice{}, nil, false
	}
	var out []store.GoogleSignInCandidate
	for _, c := range eligible {
		if slices.Contains(choice.TenantIDs, c.TenantID.String()) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		writeError(w, r, http.StatusForbidden, googleNeutralRefusal)
		return oidc.GoogleChoice{}, nil, false
	}
	return choice, out, true
}

type googleWorkspaceChoice struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// handleGoogleChoices lists the workspaces a verified Google sign-in may
// pick from: only those where the address is a member and Google sign-in is
// allowed, re-checked now.
func (s *Server) handleGoogleChoices(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	if !s.googleJSONRateLimit(w, r) {
		return
	}
	choice, eligible, ok := s.pendingChoice(w, r)
	if !ok {
		return
	}
	out := make([]googleWorkspaceChoice, 0, len(eligible))
	for _, c := range eligible {
		out = append(out, googleWorkspaceChoice{Slug: c.TenantSlug, Name: c.TenantName})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"email": choice.Email, "workspaces": out})
}

// handleGoogleChoose signs in to the picked workspace. The pick must be one
// the sealed choice lists and still eligible; anything else is refused with
// the neutral answer.
func (s *Server) handleGoogleChoose(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	// The choice cookie is ambient: a cross-site POST must not spend it.
	if !sameOriginRequest(r) {
		writeError(w, r, http.StatusForbidden, "cross-origin request refused")
		return
	}
	if !s.googleJSONRateLimit(w, r) {
		return
	}
	var req struct {
		Tenant string `json:"tenant"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	choice, eligible, ok := s.pendingChoice(w, r)
	if !ok {
		return
	}
	idx := slices.IndexFunc(eligible, func(c store.GoogleSignInCandidate) bool {
		return c.TenantSlug == strings.TrimSpace(req.Tenant)
	})
	if idx < 0 {
		writeError(w, r, http.StatusForbidden, googleNeutralRefusal)
		return
	}
	// Spent whatever happens next: one choice, one sign-in.
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: googleChoiceCookie, Value: "", Path: googleCookiePath,
		MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	if _, ok := s.googleSignInto(w, r, eligible[idx], choice.Email, false, true); !ok {
		return
	}
	redirectTo := choice.RedirectTo
	if redirectTo == "" {
		redirectTo = "/"
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"redirect_to": redirectTo})
}

// --- The workspace setting ------------------------------------------------

type googleSettingResponse struct {
	// Allowed is the workspace's switch.
	Allowed bool `json:"allowed"`
	// Configured is whether this deployment has the platform Google client
	// at all; without it the switch has no effect.
	Configured bool `json:"configured"`
	// SSORequired and OwnProvider explain a switch that is on but refused:
	// sso_required with a workspace IdP other than Google.
	SSORequired bool   `json:"sso_required"`
	OwnProvider string `json:"own_provider,omitempty"`
	// Effective is whether a member can actually sign in with the shared
	// button today.
	Effective bool       `json:"effective"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

func (s *Server) handleGetGoogleSetting(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	setting, err := s.db.GoogleSignInSettingFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	identity, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := googleSettingResponse{
		Allowed: setting.Allowed, Configured: s.google != nil,
		SSORequired: identity.SSORequired, UpdatedAt: setting.UpdatedAt,
	}
	if cfg, err := s.db.OIDCConfigByTenant(r.Context(), p.TenantID); err == nil {
		out.OwnProvider = oidcProviderFor(cfg.Issuer)
	} else if !errors.Is(err, store.ErrNoOIDCConfig) {
		s.fail(w, r, err)
		return
	}
	out.Effective = out.Configured && out.Allowed && (!out.SSORequired || out.OwnProvider == "google")
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handlePutGoogleSetting(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Allowed *bool `json:"allowed"`
	}
	if err := decodeJSON(w, r, &req); err != nil || req.Allowed == nil {
		writeError(w, r, http.StatusBadRequest, "allowed (true or false) is required")
		return
	}
	// Before anything is written, as every sign-in setting's save.
	if !s.requireStepUp(w, r, p, "signin.google_allowed") {
		return
	}
	before, err := s.db.PutGoogleSignInAllowed(r.Context(), p.TenantID, p.UserID, *req.Allowed)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "signin.google_allowed", "tenant", p.TenantID.String(), map[string]any{
		"allowed": *req.Allowed, "was": before, "platform_configured": s.google != nil,
	})
	s.handleGetGoogleSetting(w, r)
}
