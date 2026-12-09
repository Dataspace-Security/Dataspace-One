package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// oidcStateCookie holds the in-flight sign-in. Distinct from the session
// cookie, short-lived, and cleared the moment the callback consumes it.
const oidcStateCookie = "dlp_oidc"

// Throttling the two unauthenticated OIDC endpoints, closing the gap
// docs/features/13-production-readiness-operations.md's "Rate limiting"
// entry names by name: "/api/v1/session and the email-OTP request/verify
// pair are the exceptions, not the rule." Start triggers IdP discovery (a
// cache miss is a real outbound call, see providerCacheTTL in
// internal/server/oidc) and Callback always does -- Complete exchanges
// whatever code and state the caller hands it for a token at the tenant's
// real identity provider, every time, whether or not that code is genuine.
// An unthrottled caller can force this process to hammer a customer's IdP
// with bogus exchanges; this bounds that the same way the OTP endpoints
// bound mailbombing and code-guessing, reusing the same fixed-window
// counter (store.RecordLoginAttempt) rather than inventing a fourth one.
//
// Generous on purpose, like every other throttle here: a real sign-in
// retries at most a handful of times, and a limit that trips during
// ordinary use is a limit that gets disabled at the first support ticket.
const (
	oidcStartRateLimitWindow    = 5 * time.Minute
	oidcStartRateLimitMax       = 20
	oidcCallbackRateLimitWindow = 5 * time.Minute
	oidcCallbackRateLimitMax    = 20
)

// checkOIDCRateLimit is checkOTPRateLimit's shape, but for a browser
// navigation rather than an XHR call: failSignIn's own comment is why --
// a raw JSON error body here is a dead end with no way back for a user
// mid-redirect from their identity provider, so a refusal sends them back
// to the console with a readable message instead of writeError's body.
func (s *Server) checkOIDCRateLimit(w http.ResponseWriter, r *http.Request, prefix string, window time.Duration, max int) bool {
	key := prefix + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, window, time.Now())
	if err != nil {
		s.log.Warn("oidc rate limit check failed; allowing the request", "err", err)
		return true
	}
	if attempts > max {
		w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
		s.log.Warn("oidc rate limited", "ip", clientIP(r), "attempts", attempts,
			"request_id", RequestIDFrom(r.Context()))
		s.failSignIn(w, r, "Too many sign-in attempts. Please wait a few minutes and try again.")
		return false
	}
	return true
}

type authMethods struct {
	// OIDC reports whether single sign-on is available for the named tenant.
	OIDC bool `json:"oidc"`
	// OIDCProvider hints which identity provider the tenant's issuer is, so
	// the sign-in page can show a branded button ("Sign in with Google")
	// with the matching icon instead of a generic "Continue with SSO". Never
	// more than a hint: it is derived from the issuer hostname, which is no
	// more sensitive than "SSO is configured for this tenant" already is --
	// see the package comment on handleAuthMethods.
	OIDCProvider string `json:"oidc_provider,omitempty"`
	// EmailOTP reports whether a one-time code by email is available as a
	// sign-in method. Deployment-wide, like DevToken: whether an SMTP relay
	// is configured, not a per-tenant setting.
	EmailOTP bool `json:"email_otp"`
	// DevToken reports whether the development token verifier is enabled. It
	// is surfaced so the console can stop showing a token box in a deployment
	// that has real authentication.
	DevToken bool   `json:"dev_token"`
	Tenant   string `json:"tenant,omitempty"`
	// OTPFallbackUntil is set while a break-glass owner has opened
	// email-code sign-in to everyone because SSO is broken -- see
	// handleOIDCFallback. The sign-in page leads with the email code and
	// says why while it is set.
	OTPFallbackUntil *time.Time `json:"otp_fallback_until,omitempty"`
	// Signup reports whether self-serve workspace creation is offered, so
	// the sign-in page can link to it. Deployment-wide, like DevToken.
	Signup bool `json:"signup"`
	// SAML is whether SAML sign-in is configured and on for the named
	// tenant; Passkey whether this deployment accepts passkey sign-in
	// (it has a public address to bind credentials to). See saml.go, mfa.go.
	SAML    bool `json:"saml"`
	Passkey bool `json:"passkey"`
	// AgentDistributionEnabled is whether this deployment serves the agent
	// installer at all (agentdist.go), deployment-wide like DevToken: the
	// console's add-devices page shows download commands and installer files
	// only when it is, and an honest notice when it is not.
	AgentDistributionEnabled bool `json:"agent_distribution_enabled"`
	// Discovered is true when ?email= named an address at a domain a
	// workspace has verified; Tenant is then that workspace's slug. Domain
	// is the domain read from the address, so the page can say "acme.in
	// uses Microsoft sign-in" or that it could not match it.
	Discovered bool   `json:"discovered,omitempty"`
	Domain     string `json:"domain,omitempty"`
	// LocalAuth reports whether local email+password authentication is
	// available (private on-prem deployments only).
	LocalAuth bool `json:"local_auth,omitempty"`
	// LDAP is whether directory (LDAP / Active Directory) sign-in is on for
	// the named tenant (ldap_signin.go): the sign-in page then offers a
	// username-and-password form that checks with the directory.
	LDAP bool `json:"ldap,omitempty"`
}

// handleAuthMethods tells the sign-in page what to offer.
//
// Deliberately not an oracle: it reports whether SSO is configured for a slug
// that was asked about, which a would-be attacker learns anyway by starting the
// flow. It does not enumerate tenants.
func (s *Server) handleAuthMethods(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSpace(r.URL.Query().Get("tenant"))

	// Email-first sign-in (gaps-p3, GA8): ?email= with no tenant resolves
	// the workspace that verified the address's domain. By domain only: the
	// person's own part of the address is never looked at, so the answer is
	// the same for every address at a domain, account or not.
	var discoveredDomain string
	discovered := false
	if email := r.URL.Query().Get("email"); email != "" && slug == "" {
		found, domain, answered := s.discoverTenant(w, r, email)
		if answered {
			return
		}
		discoveredDomain, slug, discovered = domain, found, found != ""
	}

	// In a single-tenant deployment there is nothing sensible to ask an
	// operator to type, so resolve it for them.
	if slug == "" {
		slug = s.soleTenantSlug(r.Context())
	}

	methods := authMethods{DevToken: s.devTokenEnabled, EmailOTP: s.mailer != nil, Tenant: slug,
		Signup: s.selfServeSignup,
		// True only when this deployment serves the agent installer
		// (agentdist.go): main sets InstallerURL on that path and never
		// without it. The console shows its download commands and installer
		// files only when it is.
		AgentDistributionEnabled: s.installerURL != "",
		Discovered:               discovered, Domain: discoveredDomain}
	// The lookups use the tenant the input names ("QA Operator Demo" is
	// qa-operator-demo), but Tenant above stays what was asked about: echoing
	// the resolved slug would confirm which typed names are real workspaces.
	if slug != "" {
		slug = s.signInSlug(r.Context(), slug)
	}
	if slug != "" && s.oidc != nil {
		if cfg, err := s.db.OIDCConfigBySlug(r.Context(), slug); err == nil {
			methods.OIDC = true
			methods.OIDCProvider = oidcProviderFor(cfg.Issuer)
		}
	}
	methods.Passkey = s.webauthn != nil
	if slug != "" && s.samlSP.Ready() {
		if cfg, err := s.db.SAMLConfigBySlug(r.Context(), slug); err == nil && cfg.Enabled {
			methods.SAML = true
		}
	}
	if slug != "" && methods.EmailOTP {
		if a, err := s.db.TenantAccountBySlug(r.Context(), slug); err == nil &&
			a.OTPFallbackUntil != nil && a.OTPFallbackUntil.After(time.Now()) {
			methods.OTPFallbackUntil = a.OTPFallbackUntil
		}
	}
	if slug != "" {
		if id, err := s.db.TenantIDBySlug(r.Context(), slug); err == nil {
			if cfg, err := s.db.LDAPSignIn(r.Context(), id); err == nil && cfg.Enabled {
				methods.LDAP = true
			}
		}
	}
	// Local email+password authentication is available on private (single-tenant)
	// deployments where local accounts are supported.
	methods.LocalAuth = s.singleTenant

	writeJSON(w, r, http.StatusOK, methods)
}

// handleOIDCStart redirects the browser to the tenant's identity provider.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.checkOIDCRateLimit(w, r, "oidc-start:", oidcStartRateLimitWindow, oidcStartRateLimitMax) {
		return
	}
	if s.oidc == nil {
		s.failSignIn(w, r, "Single sign-on is not configured for this deployment.")
		return
	}

	slug := s.signInSlug(r.Context(), r.URL.Query().Get("tenant"))
	if slug == "" {
		s.failSignIn(w, r, "Enter your organisation to continue.")
		return
	}

	result, err := s.oidc.Start(r.Context(), slug, r.URL.Query().Get("redirect_to"))
	if err != nil {
		// Send the browser back to the console with something readable. This
		// is a navigation, not an API call -- a JSON error body here is a dead
		// end with no way back, which is exactly what the user does not need
		// while trying to sign in.
		if errors.Is(err, oidc.ErrNotConfigured) {
			s.failSignIn(w, r, "Single sign-on is not set up for that organisation.")
			return
		}
		s.log.Error("could not start sign-in", "err", err, "tenant", slug)
		s.failSignIn(w, r, "The identity provider could not be reached. Try again, or contact your administrator.")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    result.SealedState,
		Path:     RedirectPathPrefix,
		MaxAge:   int(oidc.AuthRequestLifetime.Seconds()),
		HttpOnly: true,
		// Strict is wrong here: the cookie has to survive the IdP redirecting
		// the browser back to us, which is a cross-site navigation.
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})

	http.Redirect(w, r, result.AuthURL, http.StatusFound)
}

// RedirectPathPrefix scopes the state cookie to the callback route, so it is
// not attached to every request the console makes.
const RedirectPathPrefix = "/api/v1/auth/oidc"

// handleOIDCCallback completes the sign-in and issues a session.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.checkOIDCRateLimit(w, r, "oidc-callback:", oidcCallbackRateLimitWindow, oidcCallbackRateLimitMax) {
		return
	}
	// Clear the state cookie whatever happens next. Leaving it would let a
	// failed attempt be retried with a code the attacker supplies. Cleared
	// before anything is written, as the SAML ACS does: a Set-Cookie added
	// after the redirect (a defer did this once) never reaches the browser.
	// The request still carries the cookie, so it is read below as before.
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: "", Path: RedirectPathPrefix,
		MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})

	if s.oidc == nil {
		s.failSignIn(w, r, "Single sign-on is not configured for this deployment.")
		return
	}

	// The IdP reports its own failures here -- a user who cancelled, or a
	// consent that was refused.
	if idpError := r.URL.Query().Get("error"); idpError != "" {
		s.log.Info("identity provider refused the sign-in", "error", idpError)
		s.failSignIn(w, r, "The identity provider did not complete the sign-in.")
		return
	}

	cookie, err := r.Cookie(oidcStateCookie)
	if err != nil || cookie.Value == "" {
		s.failSignIn(w, r, "This sign-in link has expired. Please try again.")
		return
	}

	identity, err := s.oidc.Complete(r.Context(), cookie.Value,
		r.URL.Query().Get("code"), r.URL.Query().Get("state"))
	if err != nil {
		s.log.Warn("sign-in failed", "err", err, "request_id", RequestIDFrom(r.Context()))
		s.failSignIn(w, r, "Sign-in could not be completed.")
		return
	}

	// M1: an account created here as an Owner or Admin waits for a second
	// person when the workspace asks for one; until then it is an Analyst.
	user, prov, err := s.oidc.ResolveUserGated(r.Context(), identity, s.ssoProvisionRole)
	if err != nil {
		s.log.Warn("no console account for a verified identity",
			"email", identity.Email, "tenant", identity.TenantID, "err", err)
		s.failSignIn(w, r, "You do not have access to this console. Ask an administrator to add your account.")
		return
	}
	if prov.Created {
		s.auditElevation(r.Context(), user.TenantID, nil, "user.provision", user.ID, map[string]any{
			"email": user.Email, "role": user.Role, "wanted_role": prov.Wanted, "via": "oidc",
		})
		s.afterSSOProvision(r.Context(), user, prov.Wanted, "oidc", "the workspace's OIDC default role")
	} else if cfg, err := s.db.OIDCConfigByTenant(r.Context(), user.TenantID); err == nil {
		// L-5: a grant held at provisioning that expired unanswered is
		// asked for again on the next sign-in, while the default role
		// still asks for it.
		s.refileHeldElevation(r.Context(), user, cfg.DefaultRole, "oidc", "", "the workspace's OIDC default role, at a later sign-in", nil)
	}
	// The suspension and IP allow-list checks, the session recording that
	// it came through OIDC -- and, when the IdP asserted MFA and the
	// workspace accepts that, that the second factor is already proven.
	if _, ok := s.issueSession(w, r, user, store.SessionOptions{
		AuthMethod: store.AuthMethodOIDC,
		MFAMethod:  s.idpMFAMethod(r, user.TenantID, identity.MFA),
	}, true); !ok {
		return
	}

	s.log.Info("signed in via oidc",
		"email", user.Email, "tenant", user.TenantID, "role", user.Role, "idp_mfa", identity.MFA)

	http.Redirect(w, r, identity.RedirectTo, http.StatusFound)
}

// failSignIn sends the browser back to the console with a message it can show.
//
// A redirect rather than a JSON error: the user is mid-navigation from the
// identity provider, and rendering raw JSON at them is a dead end with no way
// back.
func (s *Server) failSignIn(w http.ResponseWriter, r *http.Request, message string) {
	target := "/?" + urlValues("sso_error", message)
	http.Redirect(w, r, target, http.StatusFound)
}

func urlValues(key, value string) string {
	return key + "=" + queryEscape(value)
}

func queryEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('+')
		default:
			for _, c := range []byte(string(r)) {
				b.WriteByte('%')
				const hex = "0123456789ABCDEF"
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0x0f])
			}
		}
	}
	return b.String()
}

// oidcProviderFor hints which identity provider an issuer belongs to, from
// its hostname alone.
//
// A hint, not a fact the rest of the system relies on: Start and Complete
// never call this, and it decides nothing about how a sign-in is verified --
// go-oidc's discovery and the id_token's own checks are unchanged whatever
// this returns. Its only job is telling the sign-in page which icon and
// label to show, so a mismatch here costs a wrong button, not a wrong
// authentication.
func oidcProviderFor(issuer string) string {
	host := strings.ToLower(issuer)
	if u, err := url.Parse(issuer); err == nil && u.Host != "" {
		host = strings.ToLower(u.Host)
	}
	switch {
	case host == "accounts.google.com" || strings.HasSuffix(host, ".accounts.google.com"):
		return "google"
	case strings.Contains(host, "login.microsoftonline.com") || strings.Contains(host, "sts.windows.net"):
		return "microsoft"
	case strings.HasSuffix(host, ".okta.com") || strings.HasSuffix(host, ".oktapreview.com"):
		return "okta"
	default:
		return "generic"
	}
}

// --- Configuration --------------------------------------------------------

type oidcConfigRequest struct {
	Issuer         string            `json:"issuer"`
	ClientID       string            `json:"client_id"`
	ClientSecret   string            `json:"client_secret"`
	AllowedDomains []string          `json:"allowed_domains"`
	ProvisionUsers bool              `json:"provision_users"`
	DefaultRole    string            `json:"default_role"`
	GroupRoleMap   map[string]string `json:"group_role_map"`
	EnforceIDPMFA  bool              `json:"enforce_idp_mfa"`
}

// validateOIDCConfigSettings checks the auto-provisioning default role a
// settings save would persist, for the caller about to save it. Empty means
// "no default" and is always fine. A non-empty value must name a built-in
// role or the employee role (0170) -- the vocabulary the CHECK constraint on
// users.role accepts for auto-created accounts -- and "owner" additionally
// requires the caller to be an owner: an admin's auto-provisioning setting
// must never be able to hand out the owner role, because provisioning turns
// every IdP login on an allowed domain into that role by itself.
func validateOIDCConfigSettings(callerRole string, req oidcConfigRequest) error {
	if req.DefaultRole == "" {
		return nil
	}
	if !validProvisionedRole(req.DefaultRole) {
		return fmt.Errorf("default_role %q is not a built-in role", req.DefaultRole)
	}
	if req.DefaultRole == "owner" && callerRole != "owner" {
		return fmt.Errorf("only the workspace owner can set the provisioned default role to owner")
	}
	return nil
}

type oidcConfigResponse struct {
	Issuer         string            `json:"issuer"`
	Provider       string            `json:"provider,omitempty"`
	ClientID       string            `json:"client_id"`
	AllowedDomains []string          `json:"allowed_domains"`
	ProvisionUsers bool              `json:"provision_users"`
	DefaultRole    string            `json:"default_role"`
	GroupRoleMap   map[string]string `json:"group_role_map"`
	EnforceIDPMFA  bool              `json:"enforce_idp_mfa"`
	// The secret is never returned. There is no endpoint that can read one
	// back, because there is no reason for the console to ever hold it.
	SecretSet bool `json:"secret_set"`
}

func (s *Server) handleGetOIDCConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	cfg, err := s.db.OIDCConfigByTenant(r.Context(), p.TenantID)
	if err != nil {
		if errors.Is(err, store.ErrNoOIDCConfig) {
			writeJSON(w, r, http.StatusOK, oidcConfigResponse{AllowedDomains: []string{}})
			return
		}
		s.fail(w, r, err)
		return
	}

	domains := cfg.AllowedDomains
	if domains == nil {
		// A Go nil slice and an empty one both marshal to "no domains
		// restrict this", but only one of them is `null` in the response --
		// and a client that reads `allowed_domains.join(...)` straight off
		// the JSON has no reason to expect the field it was promised an
		// array could be absent. Found by loading a never-configured
		// tenant's settings page in a real browser and watching the whole
		// page go blank on an uncaught TypeError.
		domains = []string{}
	}
	groupRoleMap := cfg.GroupRoleMap
	if groupRoleMap == nil {
		groupRoleMap = map[string]string{}
	}
	writeJSON(w, r, http.StatusOK, oidcConfigResponse{
		Issuer: cfg.Issuer, Provider: oidcProviderFor(cfg.Issuer), ClientID: cfg.ClientID,
		AllowedDomains: domains, ProvisionUsers: cfg.ProvisionUsers,
		DefaultRole: cfg.DefaultRole, SecretSet: len(cfg.ClientSecret) > 0,
		GroupRoleMap: groupRoleMap, EnforceIDPMFA: cfg.EnforceIDPMFA,
	})
}

func (s *Server) handlePutOIDCConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	// Setting up or changing SSO is the paid part. Sign-in through a
	// configuration a workspace already has is deliberately not gated: taking
	// SSO away after a downgrade could sign a whole company out, and on a
	// deployment with no mail relay there is no other way back in.
	if !s.requireFeature(w, r, p, billing.FeatureSSO) {
		return
	}
	// The save itself is owner-only, after the paid gate: an administrator who
	// can point SSO at an identity provider they control could assert the
	// owner's email, and with accept_idp_mfa (default on) that mints a full
	// owner session -- an escalation past the owner-lock rule with no owner
	// involved afterwards. Only the owner may save the sign-in configuration.
	// The break-glass session (the way back in when SSO is the thing that is
	// broken) is the owner's, so it passes this gate and its own step-up
	// exemption below.
	if p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only the workspace owner can do this")
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
		return
	}

	var req oidcConfigRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	issuer := strings.TrimSpace(req.Issuer)
	if !strings.HasPrefix(issuer, "https://") {
		// http would put the discovery document, the JWKS, and the code
		// exchange on the wire in clear.
		writeError(w, r, http.StatusBadRequest, "issuer must be an https URL")
		return
	}
	if strings.TrimSpace(req.ClientID) == "" || req.ClientSecret == "" {
		writeError(w, r, http.StatusBadRequest, "client_id and client_secret are required")
		return
	}

	// The stored values are checked as well: DefaultRole is stamped onto
	// every account ResolveUser auto-creates when provisioning is on. An
	// admin that could name "owner"
	// would mint owner accounts straight from the IdP login -- an escalation
	// past the owner-lock rule, with no admin involved afterwards. Unknown
	// role names are rejected so the value stays inside the migration's
	// CHECK constraint, and owner is only one an owner may set.
	if err := validateOIDCConfigSettings(p.Role, req); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// The step-up runs before anything is written: a refused step-up writes
	// no configuration, no audit row, and no second response -- the save is
	// not merely annotated, it is blocked. This is the fail-open the previous
	// order allowed: PutOIDCConfig ran first, then a failed step-up was only
	// recorded, and the handler kept going to a second write.
	if !s.signingSaveStepUp(w, r, p, "oidc.configure") {
		return
	}

	sealed, err := oidc.SealSecret(r.Context(), s.sealer, req.ClientSecret)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The save is owner-only, so it is always a break-glass mint: rotating the
	// owner recovery code and handing that freshly-minted code back to the
	// owner who proved the step-up. That code is the one way in that skips the
	// IP allow-list, so it is minted only here, by an owner.
	//
	// Minted BEFORE anything is written, and written in the same transaction
	// as the configuration (and the fallback close): a failure anywhere leaves
	// the old IdP and the old code exactly as they were, never a live new IdP
	// beside a code the owner was not shown.
	recovery, err := mintRecoveryCode()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// M1: a default role that would make everyone who signs in an Owner or
	// Admin waits for a second person. The rest of the save applies now (it
	// rotates the recovery code, which must reach this owner); the default
	// role stays what it was until the approval.
	defaultRole, held, err := s.heldOIDCDefaultRole(r.Context(), p.TenantID, req.DefaultRole)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.PutOIDCConfigWithRecoveryCode(r.Context(), store.OIDCConfig{
		TenantID: p.TenantID, Issuer: issuer, ClientID: strings.TrimSpace(req.ClientID),
		ClientSecret: sealed, AllowedDomains: req.AllowedDomains,
		ProvisionUsers: req.ProvisionUsers, DefaultRole: defaultRole,
		GroupRoleMap:  req.GroupRoleMap,
		EnforceIDPMFA: req.EnforceIDPMFA,
	}, p.UserID, hashRecoveryCode(recovery)); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"issuer": issuer, "recovery_code": "rotated", "default_role": defaultRole}
	if held {
		detail["default_role_held"] = req.DefaultRole
	}
	s.auditOn(r, p, "oidc.configure", "tenant", p.TenantID.String(), detail)

	out := map[string]any{"configured": true, "recovery_code": recovery}
	if held {
		out["pending_approval"] = s.holdOIDCDefaultRole(r, p, req.DefaultRole, defaultRole)
	}
	s.log.Info("identity provider configured", "tenant", p.TenantID, "issuer", issuer)
	writeJSON(w, r, http.StatusOK, out)
}

// heldOIDCDefaultRole is the default role an OIDC save writes: the one asked
// for, unless it raises the default to Owner or Admin while the workspace
// wants a second person for that -- then the current one (Analyst when
// there is none), with held set.
func (s *Server) heldOIDCDefaultRole(ctx context.Context, tenantID uuid.UUID, asked string) (string, bool, error) {
	if !adminRole(asked) {
		return asked, false, nil
	}
	current := heldRole
	if cfg, err := s.db.OIDCConfigByTenant(ctx, tenantID); err == nil {
		current = cfg.DefaultRole
	} else if !errors.Is(err, store.ErrNoOIDCConfig) {
		return "", false, err
	}
	if roleRank(asked) <= roleRank(current) {
		return asked, false, nil
	}
	on, err := s.adminGrantHeld(ctx, tenantID)
	if err != nil || !on {
		return asked, false, err
	}
	return current, true, nil
}

// holdOIDCDefaultRole files the held default role and says so. The save has
// already happened, so a failure to file is reported in the answer rather
// than failing it (the recovery code in that answer must reach the owner).
func (s *Server) holdOIDCDefaultRole(r *http.Request, p tenancy.Principal, asked, kept string) map[string]any {
	body, _ := json.Marshal(map[string]string{"default_role": asked})
	summary := fmt.Sprintf("set the OIDC default role to %s, so every account SSO creates is %s",
		roleTitleBare(asked), roleTitle(asked))
	id, _, err := s.requestPlainReplay(r.Context(), p, replayParams{
		Route: "oidc.default_role", Plain: body, Summary: summary, Role: asked, Via: "oidc",
	}, changeReason(r, summary))
	if err != nil {
		s.log.Error("could not file the approval for the OIDC default role", "tenant", p.TenantID, "err", err)
		return map[string]any{"error": fmt.Sprintf(
			"Saved, but the default role could not be sent for approval; it stays %s. Save again to retry.", roleTitleBare(kept))}
	}
	return pendingApproval(id, fmt.Sprintf(
		"Saved. Making %s the default role waits for another member of this workspace to approve it in Change approvals; until then new SSO accounts get the %s role.",
		roleTitleBare(asked), roleTitleBare(kept)))
}

// signingSaveStepUp is the step-up a sign-in configuration save owes, with
// the break-glass exemption: a break-glass session is the owner's way back
// in when SSO is broken, and it has to be able to save the fixed
// configuration without the second factor it exists to bypass.
func (s *Server) signingSaveStepUp(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string) bool {
	if p.BreakGlass {
		return true
	}
	return s.requireStepUp(w, r, p, action)
}
