package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Account lifecycle: trial, payment failure, suspension, and the SSO
// break-glass path. The rules are internal/server/tenancy/account.go; this
// file loads the facts, applies the answer to every authenticated request,
// and exposes the handful of endpoints that change them.
//
// What is deliberately not here: anything on the agent path. Device
// check-in and ingest live in internal/server/agentapi behind device
// certificates and never consult the account state -- a tenant whose card
// was declined is still a tenant whose laptops are leaking data, and the
// agents keep enforcing the last published bundle in every state below.

// accountStateCacheTTL bounds how stale a tenant's state may be on the
// request path. Thirty seconds: the state changes on the order of days, a
// suspension lifted by the platform should be felt within a minute (the
// board's promise), and reading the tenant row on every request would be
// one more query on the hottest path in the process for a fact that almost
// never changes.
const accountStateCacheTTL = 30 * time.Second

type cachedAccountState struct {
	facts   store.TenantAccount
	loaded  time.Time
	missing bool
}

// SetAccountStateCacheTTL overrides the cache, the same override pattern
// SetLoginRateLimit gives tests. A negative value disables caching, so a test
// that changes a tenant's state through the store sees it on the next call.
func (s *Server) SetAccountStateCacheTTL(d time.Duration) {
	s.accountCacheTTL = d
}

func (s *Server) accountStateCacheTTLFor() time.Duration {
	if s.accountCacheTTL != 0 {
		return s.accountCacheTTL
	}
	return accountStateCacheTTL
}

// accountFacts reads the tenant's billing row, from the cache when fresh.
func (s *Server) accountFacts(ctx context.Context, tenantID uuid.UUID) (store.TenantAccount, error) {
	ttl := s.accountStateCacheTTLFor()
	now := time.Now()
	if ttl > 0 {
		s.accountCacheMu.Lock()
		c, ok := s.accountCache[tenantID]
		s.accountCacheMu.Unlock()
		if ok && now.Sub(c.loaded) < ttl {
			if c.missing {
				return store.TenantAccount{}, pgx.ErrNoRows
			}
			return c.facts, nil
		}
	}

	facts, err := s.db.TenantAccount(ctx, tenantID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return store.TenantAccount{}, err
	}
	if ttl > 0 {
		s.accountCacheMu.Lock()
		if s.accountCache == nil {
			s.accountCache = map[uuid.UUID]cachedAccountState{}
		}
		s.accountCache[tenantID] = cachedAccountState{facts: facts, loaded: now, missing: err != nil}
		s.accountCacheMu.Unlock()
	}
	return facts, err
}

// forgetAccountState drops one tenant from the cache, so a platform
// operation is felt by the next request on this replica rather than up to
// thirty seconds later. Other replicas wait out the TTL.
func (s *Server) forgetAccountState(tenantID uuid.UUID) {
	s.accountCacheMu.Lock()
	delete(s.accountCache, tenantID)
	s.accountCacheMu.Unlock()
}

func accountStateOf(a store.TenantAccount, now time.Time) tenancy.State {
	return tenancy.AccountState(tenancy.Tenant{
		Plan: a.Plan, TrialEndsAt: a.TrialEndsAt,
		SuspendedAt: a.SuspendedAt, SuspendedReason: a.SuspendedReason,
		PaymentFailedAt: a.PaymentFailedAt, DunningStep: a.DunningStep,
		ReadOnlySince: a.ReadOnlySince,
	}, now)
}

// accountStateFor is the state as the given principal should see it.
func (s *Server) accountStateFor(ctx context.Context, p tenancy.Principal) (tenancy.State, error) {
	facts, err := s.accountFacts(ctx, p.TenantID)
	if err != nil {
		return tenancy.State{}, err
	}
	return accountStateOf(facts, time.Now()).ForRole(p.Role), nil
}

// serveAuthenticated is the last step of authenticate: with the principal
// resolved, apply the account state and run the handler.
//
// Fails open on a store error, the same choice every rate limiter here
// makes and for the same reason: a billing gate that fails closed on a
// database hiccup locks every tenant out of a console that would otherwise
// still work for reads, and the handler's own query will report the outage
// honestly if it is a real one.
func (s *Server) serveAuthenticated(w http.ResponseWriter, r *http.Request, p tenancy.Principal, next http.HandlerFunc) {
	// The employee role reaches its own self-service surface and nothing
	// else, whatever a handler's own gate would say (selfservice.go).
	if p.Role == roleEmployee && !employeeAllowed(r.Method, r.URL.Path) {
		writeError(w, r, http.StatusForbidden, "This account can only see its own activity.")
		return
	}

	// gaps-p8 (GC2): every audit row this request writes carries the role,
	// address and client of the person acting.
	r = r.WithContext(store.WithAuditContext(r.Context(), store.AuditContext{
		ActorRole: p.Role, IP: clientIP(r), UserAgent: r.UserAgent(),
	}))
	state, err := s.accountStateFor(r.Context(), p)
	if err != nil {
		s.log.Warn("account state unavailable; allowing the request",
			"err", err, "tenant", p.TenantID, "request_id", RequestIDFrom(r.Context()))
		s.serveIdempotent(w, r.WithContext(tenancy.WithPrincipal(r.Context(), p)), p, next)
		return
	}
	ctx := tenancy.WithAccountState(tenancy.WithPrincipal(r.Context(), p), state)

	if !state.SignInAllowed(p.Role) && !suspensionExempt(r.Method, r.URL.Path) {
		// A session or token issued before the suspension. Owners keep
		// theirs; everyone else is refused here, not only at sign-in --
		// except for the door out (suspensionExempt): a person who is
		// refused still gets to read why, sign out, and leave for a
		// workspace that is not suspended.
		writeError(w, r, http.StatusForbidden, "This workspace is suspended. Only owners can sign in.")
		return
	}

	if !state.EnrollAllowed && isEnrollmentWrite(r) {
		writeLocked(w, r, state, "Enrollment is paused while the account is "+modeText(state.Mode)+".")
		return
	}

	if !state.WriteAllowed && !writeExempt(r.Method, r.URL.Path) {
		writeLocked(w, r, state, "The console is read-only while the account is "+modeText(state.Mode)+".")
		return
	}

	// Idempotency-Key, when the request carries one (idempotency.go): after
	// every gate, so a replay is still authenticated and still refused when
	// the account is locked, and before the handler, so it does not run twice.
	s.serveIdempotent(w, r.WithContext(ctx), p, next)
}

// writeLocked is the refusal a read-only console gives a write: 423 Locked,
// which is neither "you may not" (403) nor "sign in" (401) -- the caller is
// who they say and allowed to do this, and the resource is held shut.
func writeLocked(w http.ResponseWriter, r *http.Request, state tenancy.State, msg string) {
	writeJSON(w, r, http.StatusLocked, map[string]any{
		"error":      msg,
		"state":      state.Mode,
		"request_id": RequestIDFrom(r.Context()),
	})
}

func modeText(m tenancy.Mode) string {
	switch m {
	case tenancy.ModeTrialEnded:
		return "waiting for a plan"
	case tenancy.ModeSuspended:
		return "suspended"
	default:
		return "overdue"
	}
}

// suspensionExempt is what every member of a suspended workspace may still
// do, owner or not: read their own session and the account's standing (so
// the console can say what happened), sign out, and switch to another
// workspace they belong to. None of these touches the suspended tenant's
// data; refusing them traps a person in a workspace they cannot use.
func suspensionExempt(method, path string) bool {
	switch {
	case method == http.MethodGet && (path == "/api/v1/session" || path == "/api/v1/account"):
		return true
	case method == http.MethodDelete && path == "/api/v1/session":
		return true
	case method == http.MethodPost && isWorkspaceSwitch(path):
		return true
	}
	return false
}

// isWorkspaceSwitch matches POST /api/v1/workspaces/{slug}/switch and
// nothing else under /api/v1/workspaces.
func isWorkspaceSwitch(path string) bool {
	rest, ok := strings.CutPrefix(path, "/api/v1/workspaces/")
	if !ok {
		return false
	}
	slug, ok := strings.CutSuffix(rest, "/switch")
	return ok && slug != "" && !strings.Contains(slug, "/")
}

// writeExempt is what a read-only console still lets through, as an
// explicit list rather than a shape: every read; the door out
// (suspensionExempt: sign-out and the workspace switch); anything under
// billing and account, since paying is the way out of read-only; the one
// export that is a POST (DSAR); the break-glass fallback; and the writes
// that record only the person's own console state -- dismissing the
// onboarding card, marking notifications or release notes seen -- which a
// tenant's standing has no claim on. A path that merely contains "/export"
// is not on the list: DELETE /api/v1/datasets/export is a write like any
// other and is refused with 423 like any other.
func writeExempt(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if suspensionExempt(method, path) {
		return true
	}
	// Proving or enrolling a second factor: an owner signing in to a
	// read-only console to pay must get past the MFA gate first.
	if mfaExempt(method, path) {
		return true
	}
	if underPath(path, "/api/v1/billing") || underPath(path, "/api/v1/account") {
		return true
	}
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/api/v1/dsar/export",
		"/api/v1/auth/oidc/fallback",
		"/api/v1/me/notifications/read",
		"/api/v1/me/notifications/unread",
		"/api/v1/me/releases/seen",
		"/api/v1/onboarding/dismiss",
		"/api/v1/onboarding/restore":
		return true
	}
	return false
}

// underPath is prefix matching at a path boundary: /api/v1/account and
// /api/v1/account/suspend, not /api/v1/accounting.
func underPath(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func isEnrollmentWrite(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/enrollment-tokens")
}

// signInRefused is the check every session-issuing endpoint makes
// before minting a cookie: a non-owner of a suspended workspace is told so
// in words, rather than signed in and refused on the next request.
func (s *Server) signInRefused(ctx context.Context, tenantID uuid.UUID, role string) (string, bool) {
	facts, err := s.accountFacts(ctx, tenantID)
	if err != nil {
		return "", false
	}
	if accountStateOf(facts, time.Now()).SignInAllowed(role) {
		return "", false
	}
	return "This workspace is suspended. Only owners can sign in.", true
}

// --- GET /api/v1/account --------------------------------------------------

type accountResponse struct {
	tenancy.State
	Tenant string `json:"tenant"`
	Slug   string `json:"slug"`
	// Features says which gated features the plan includes, and
	// RetentionCapDays the most days of events it keeps (0: no cap), so a
	// page can say "on Team" before anyone fills in a form.
	Features         map[billing.Feature]bool `json:"features"`
	RetentionCapDays int                      `json:"retention_cap_days"`
	// Products is the per-product effective feature set the tenant holds: the
	// product key (dlp|patcher) to each feature's on/off state, resolved by
	// billing.EffectiveFeatures with the platform kill switch applied. It is
	// the console's source of truth for which products are purchased (a key
	// present here is a product the tenant holds an entitlement for) and which
	// per-product features are entitled, so nav/routes can be gated off it.
	// The plan-based Features field above is kept intact for backward
	// compatibility; this is the per-product commercial view beside it.
	Products map[string]map[string]bool `json:"products"`
}

// handleGetAccount reports the account's standing and the banner to show.
// Every role: the state decides what the console does for everyone, and
// the banner is already narrowed to its audience by ForRole.
func (s *Server) handleGetAccount(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	facts, err := s.accountFacts(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	plan := billing.EffectivePlan(facts.Plan, facts.PendingPlan)
	// A platform kill switch is the final word: a killed DLP feature reads as
	// off here regardless of plan, so a tenant sees the platform act reflected
	// in its own account view (the GET /api/v1/account features map). The set
	// is loaded once per request; killSetFor fails open (kills nothing) on a
	// store error.
	kills := s.killSetFor(r.Context())
	features := map[billing.Feature]bool{}
	for _, f := range billing.AllFeatures {
		features[f] = (s.singleTenant || billing.Allows(plan, f)) &&
			!kills.Killed(billing.ProductDLP, f)
	}
	capDays := billing.RetentionCapDays(plan)
	if s.singleTenant {
		capDays = 0
	}
	writeJSON(w, r, http.StatusOK, accountResponse{
		State: accountStateOf(facts, time.Now()).ForRole(p.Role), Tenant: facts.Name, Slug: facts.Slug,
		Features: features, RetentionCapDays: capDays,
		Products: s.tenantProducts(r.Context(), p.TenantID, kills, features),
	})
}

// tenantProducts is the per-product effective feature set the tenant holds,
// for the console's product/feature gating. A product appears here only when
// the tenant has an entitlement row for it (a product it purchased); its map
// is the product's always-on defaults plus every paid feature the tenant is
// entitled to, each with the platform kill switch applied as the final word --
// a killed feature or product reads as off here just as it does on the agent
// bundle path (bundle/features.go) and the metering path (usage.go).
//
// This is a tenant-level view: it answers "may this tenant use this feature at
// all", which is what the nav gate needs, rather than the per-device/group
// resolution billing.EffectiveFeatures does for a signed bundle. Defaults are
// resolved through EffectiveFeatures with empty scope (no assignments apply),
// and entitled paid features are added on top -- entitlement, not assignment,
// is what a console gate turns on. Fails soft: a store error logs and still
// returns the plan-derived DLP view rather than failing the account view.
//
// DLP is always present. A DLP tenant is gated by its PLAN today
// (billing.Allows), and many such tenants have no per-product entitlement row
// yet, so the "dlp" entry is seeded from the already-computed plan feature
// map (planFeatures, the same kill-switch-aware map the Features field
// carries) and then any per-product entitlement is layered on top. This keeps
// existing DLP nav gating (siem, ticketing) reading exactly as the plan
// already hides them, and adds patcher only when the tenant holds it.
func (s *Server) tenantProducts(ctx context.Context, tenantID uuid.UUID, kills billing.KillSet, planFeatures map[billing.Feature]bool) map[string]map[string]bool {
	out := map[string]map[string]bool{}

	// DLP, from the plan: the backward-compatible gate. Mirrors the Features
	// field so a plan-based tenant with no entitlement row still sees the
	// features its plan includes, and hides the ones it does not.
	dlp := map[string]bool{}
	for f, on := range planFeatures {
		dlp[string(f)] = on
	}
	// DLP always-on defaults, with the kill switch applied like everywhere.
	for _, f := range billing.DefaultFeatures(billing.ProductDLP) {
		dlp[string(f)] = !kills.Killed(billing.ProductDLP, f)
	}
	out[string(billing.ProductDLP)] = dlp

	// The entitlement authority: the licence grant on-prem, tenant_entitlements
	// in SaaS, resolved by the single seam (entsource.go). Soft-fails to no
	// views (so the plan-derived DLP view above is still returned).
	for _, view := range s.visibleProducts(ctx, tenantID) {
		product := view.Product
		productKey := string(product)
		fs := out[productKey]
		if fs == nil {
			fs = map[string]bool{}
		}
		// Defaults, resolved through the pure resolver with empty scope so the
		// kill switch is applied exactly as it is everywhere else.
		for f, on := range billing.EffectiveFeatures(view, nil, kills, "", "") {
			fs[string(f)] = on
		}
		// Entitled paid features, on unless killed. A feature the tenant did
		// not buy is left as the plan/default decided (DLP) or absent (patcher).
		for _, f := range billing.PaidFeatures(product) {
			if view.Allowed[f] {
				fs[string(f)] = !kills.Killed(product, f)
			}
		}
		out[productKey] = fs
	}
	return out
}

// --- Platform operations --------------------------------------------------

// Suspension and the dunning clock are platform acts, not a tenant's own:
// no console role can set them, and they are reached with the platform
// token (-platform-admin-token) rather than a session. By slug in the body,
// since the operator naming the tenant is not a user of it -- the one write
// path here that takes a tenant identifier from a request, guarded by a
// secret that only the operator holds.
//
// Nothing else sets payment_failed_at today: there is no payment processor
// wired in, so POST /api/v1/account/payment-failed (and its inverse) are
// how a failed or recovered charge is recorded until one is.

const (
	platformRateLimitWindow = 5 * time.Minute
	platformRateLimitMax    = 20
)

type platformRequest struct {
	Tenant string `json:"tenant"`
	Reason string `json:"reason,omitempty"`
}

// platformAuthorized admits a platform request on either of its two credentials,
// and records which one on the request for the audit row:
//
//   - A platform operator's session cookie (operators.go): a person, named in
//     the audit chain. Not throttled per request -- a valid session is not a
//     guess -- but state changes are same-origin only, because the cookie is
//     sent by the browser on its own.
//   - The shared X-Platform-Token, for scripts: checked constant-time after a
//     per-source throttle so it cannot be guessed at line rate.
//
// A deployment with neither configured answers 503 rather than 404: "this
// server has no such endpoint" and "this server has not been given a way in"
// are different answers, and the second is the one an operator needs.
func (s *Server) platformAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if s.platformAdminToken == "" && len(s.platformOperators) == 0 {
		writeError(w, r, http.StatusServiceUnavailable, "platform operations are not configured")
		return false
	}
	// A request carries one credential: a token header is never overridden by
	// a cookie the browser happened to add.
	if r.Header.Get("X-Platform-Token") == "" {
		if sess, ok := s.operatorSessionFromRequest(r); ok {
			if !sameOriginRequest(r) {
				s.log.Warn("cross-origin platform request rejected", "path", r.URL.Path)
				writeError(w, r, http.StatusForbidden, "cross-origin request refused")
				return false
			}
			*r = *r.WithContext(context.WithValue(r.Context(), platformActorKey{}, sess.Email))
			return true
		}
	}
	key := "platform:" + clientIP(r)
	attempts, err := s.db.RecordLoginAttempt(r.Context(), key, platformRateLimitWindow, time.Now())
	if err != nil {
		s.attemptBudgetUnavailable(w, r, err)
		return false
	}
	if attempts > platformRateLimitMax {
		w.Header().Set("Retry-After", strconv.Itoa(int(platformRateLimitWindow.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	}
	got := r.Header.Get("X-Platform-Token")
	if s.platformAdminToken == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.platformAdminToken)) != 1 {
		writeError(w, r, http.StatusUnauthorized, "invalid platform token")
		return false
	}
	return true
}

func (s *Server) platformOp(w http.ResponseWriter, r *http.Request, action string,
	apply func(ctx context.Context, req platformRequest) (uuid.UUID, error)) {
	s.platformOpOn(w, r, action, "", apply)
}

// platformOpOn is platformOp with the workspace named by the route instead of
// the body (pathSlug, when not empty): the platform console's own spelling,
// POST /api/v1/platform/tenants/{slug}/suspend, which its operator cookie
// reaches -- the cookie is scoped to /api/v1/platform and does not travel to
// /api/v1/account.
func (s *Server) platformOpOn(w http.ResponseWriter, r *http.Request, action, pathSlug string,
	apply func(ctx context.Context, req platformRequest) (uuid.UUID, error)) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var req platformRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if pathSlug != "" {
		req.Tenant = pathSlug
	}
	req.Tenant = strings.TrimSpace(req.Tenant)
	if req.Tenant == "" {
		writeError(w, r, http.StatusBadRequest, "tenant is required")
		return
	}

	tenantID, err := apply(r.Context(), req)
	if err != nil {
		if errors.Is(err, store.ErrSuspendReason) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(tenantID)

	// Audited into the tenant's own log, as the platform rather than a user:
	// the owner reading the log needs to see "suspended by Dataspace on 1
	// Oct", and there is no user row to attribute it to.
	detail := map[string]any{"tenant": req.Tenant}
	if req.Reason != "" {
		detail["reason"] = req.Reason
	}
	s.auditAsPlatform(r, tenantID, action, detail)
	// And on the platform's own chain, naming who did it.
	s.auditPlatformAct(r, "platform."+action, "tenant", tenantID.String(), &tenantID, detail)

	facts, err := s.accountFacts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, accountResponse{
		State: accountStateOf(facts, time.Now()), Tenant: facts.Name, Slug: facts.Slug,
	})
}

func (s *Server) auditAsPlatform(r *http.Request, tenantID uuid.UUID, action string, detail map[string]any) {
	body := []byte("{}")
	if detail != nil {
		if marshalled, err := json.Marshal(detail); err == nil {
			body = marshalled
		}
	}
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: tenantID, ActorEmail: "platform", Action: action,
		TargetType: "tenant", TargetID: tenantID.String(), Detail: body,
	}); err != nil {
		s.log.Error("audit entry lost: the change was made but its audit row was not written",
			"action", action, "tenant", tenantID, "err", err)
	}
}

// handlePlatformSuspend: POST /api/v1/account/suspend {tenant, reason}.
func (s *Server) handlePlatformSuspend(w http.ResponseWriter, r *http.Request) {
	s.platformOp(w, r, "account.suspend", func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.SuspendTenant(ctx, req.Tenant, strings.TrimSpace(req.Reason), time.Now())
	})
}

// handlePlatformTenantSuspend: POST /api/v1/platform/tenants/{slug}/suspend
// {reason}. The same act as /api/v1/account/suspend, named by route.
func (s *Server) handlePlatformTenantSuspend(w http.ResponseWriter, r *http.Request) {
	s.platformOpOn(w, r, "account.suspend", r.PathValue("slug"), func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.SuspendTenant(ctx, req.Tenant, strings.TrimSpace(req.Reason), time.Now())
	})
}

// handlePlatformTenantUnsuspend: POST /api/v1/platform/tenants/{slug}/unsuspend.
func (s *Server) handlePlatformTenantUnsuspend(w http.ResponseWriter, r *http.Request) {
	s.platformOpOn(w, r, "account.unsuspend", r.PathValue("slug"), func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.UnsuspendTenant(ctx, req.Tenant)
	})
}

// handlePlatformUnsuspend: POST /api/v1/account/unsuspend {tenant}.
func (s *Server) handlePlatformUnsuspend(w http.ResponseWriter, r *http.Request) {
	s.platformOp(w, r, "account.unsuspend", func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.UnsuspendTenant(ctx, req.Tenant)
	})
}

// handlePlatformPaymentFailed: POST /api/v1/account/payment-failed {tenant}.
// Starts the dunning clock; the maintenance sweep advances it from here.
func (s *Server) handlePlatformPaymentFailed(w http.ResponseWriter, r *http.Request) {
	s.platformOp(w, r, "account.payment_failed", func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.MarkPaymentFailed(ctx, req.Tenant, time.Now())
	})
}

// handlePlatformPaymentRecovered: POST /api/v1/account/payment-recovered
// {tenant}. The successful charge: clears dunning and a non-payment
// suspension, and nothing else.
func (s *Server) handlePlatformPaymentRecovered(w http.ResponseWriter, r *http.Request) {
	s.platformOp(w, r, "account.payment_recovered", func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.MarkPaymentRecovered(ctx, req.Tenant)
	})
}

// --- SSO break-glass ------------------------------------------------------

// A recovery code is minted when SSO (OIDC or SAML) is configured, or by an
// owner under Sign-in settings (recoverycode.go), and shown once. It is the
// workspace's, not either SSO configuration's. When the identity provider
// breaks -- a rotated certificate is the usual way -- or an IP allow-list
// no longer matches the office's address, an owner can trade the code for
// a sixty-minute session, fix the configuration, and optionally open
// email-code sign-in to everyone until it is fixed. Owners only: this is
// the one path around the IdP, and the people it is for are the people who
// configured the IdP.

const (
	recoveryCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	// recoveryRateLimitMax failures in recoveryRateLimitWindow lock the
	// source out: "3 failures lock for 15 min", on the same fixed-window
	// counter the OTP endpoints use.
	recoveryRateLimitWindow = 15 * time.Minute
	recoveryRateLimitMax    = 3
	// otpFallbackLifetime caps how long the fallback stays open if nobody
	// ever saves a fixed SSO configuration (which closes it sooner).
	otpFallbackLifetime = 7 * 24 * time.Hour
)

// mintRecoveryCode returns a code in the form XXXX-XXXX-XXXX from an
// alphabet without 0/O and 1/I: it will be read off a screen and typed
// under stress.
func mintRecoveryCode() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("recovery code: %w", err)
	}
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(recoveryCodeAlphabet[int(c)%len(recoveryCodeAlphabet)])
	}
	return b.String(), nil
}

// normalizeRecoveryCode makes typing forgiving: case, spaces and dashes do
// not matter, the twelve characters do.
func normalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hashRecoveryCode(code string) []byte {
	sum := sha256.Sum256([]byte("dlp-recovery:" + normalizeRecoveryCode(code)))
	return sum[:]
}

type recoveryRequest struct {
	Tenant string `json:"tenant"`
	Email  string `json:"email"`
	Code   string `json:"code"`
}

// handleRecovery: POST /api/v1/auth/recovery {tenant, email, code}.
//
// One answer for every failure -- unknown tenant, no code minted,
// wrong code, code already used, not an owner -- the same discipline
// handleVerifyOTP keeps: this endpoint is unauthenticated, and it must not
// say which of those it was. The count of attempts left is reported because
// the board promises the user that number.
//
// The lockout is counted twice, and either count locks: once per source,
// and once per (tenant, email) being recovered. The first alone is only as
// good as clientIP, which a caller not behind a trusted proxy can rotate
// at will; the second cannot be rotated without also changing which owner
// is being attacked, and twelve characters from a 32-letter alphabet are
// not guessable in three tries per fifteen minutes.
//
// A code that signs someone in is spent in the same transaction that
// issues their session (store.RedeemRecoveryCode): a break-glass code is a
// bypass of the identity provider, and one that kept working after it had
// been used would be a standing bypass. Saving the SSO fix mints the next
// one, and the response says so.
func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	locked := func() {
		w.Header().Set("Retry-After", strconv.Itoa(int(recoveryRateLimitWindow.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "Too many attempts. Try again in 15 minutes.")
	}
	// The budget fails closed: a recovery code is a standing SSO bypass, so
	// a guess that cannot be counted is refused (attemptBudgetUnavailable).
	var budgetErr error
	count := func(key string) int {
		attempts, err := s.db.RecordLoginAttempt(r.Context(), key, recoveryRateLimitWindow, now)
		if err != nil {
			budgetErr = err
			return 0
		}
		return attempts
	}

	attempts := count("recovery:" + clientIP(r))
	if budgetErr != nil {
		s.attemptBudgetUnavailable(w, r, budgetErr)
		return
	}
	if attempts > recoveryRateLimitMax {
		locked()
		return
	}
	left := recoveryRateLimitMax - attempts

	var req recoveryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	slug := s.signInSlug(r.Context(), req.Tenant)
	if email == "" || slug == "" || strings.TrimSpace(req.Code) == "" {
		writeError(w, r, http.StatusBadRequest, "tenant, email and code are required")
		return
	}

	// The per-identity count. "|" cannot appear in a slug, so the key
	// cannot be made to collide with another tenant's by a crafted email.
	identity := count("recovery:" + slug + "|" + email)
	if budgetErr != nil {
		s.attemptBudgetUnavailable(w, r, budgetErr)
		return
	}
	if identity > recoveryRateLimitMax {
		locked()
		return
	} else if identityLeft := recoveryRateLimitMax - identity; identityLeft < left {
		left = identityLeft
	}

	refuse := func() {
		writeJSON(w, r, http.StatusUnauthorized, map[string]any{
			"error": fmt.Sprintf("Not a valid code. %d %s left before a 15-minute lock.",
				left, pluralWord(left, "attempt", "attempts")),
			"attempts_left": left,
			"request_id":    RequestIDFrom(r.Context()),
		})
	}

	tenantID, hash, err := s.db.SignInRecoveryCodeHash(r.Context(), slug)
	if err != nil {
		if !errors.Is(err, store.ErrNoRecoveryCode) {
			s.fail(w, r, err)
			return
		}
		refuse()
		return
	}
	if subtle.ConstantTimeCompare(hash, hashRecoveryCode(req.Code)) != 1 {
		refuse()
		return
	}

	user, err := s.db.FindUser(r.Context(), slug, email)
	if err != nil || user.TenantID != tenantID || user.Role != "owner" {
		s.log.Warn("break-glass refused for a non-owner", "tenant", tenantID, "email", email)
		refuse()
		return
	}

	session, token, err := s.db.RedeemRecoveryCode(r.Context(), user.TenantID, user.ID, hash, r.UserAgent(), clientIP(r), now)
	if err != nil {
		if errors.Is(err, store.ErrRecoveryCodeSpent) {
			// Redeemed by a racing request, or rotated by a save, between
			// the compare above and here. The same answer as a wrong code.
			refuse()
			return
		}
		s.fail(w, r, err)
		return
	}

	p := tenancy.Principal{UserID: user.ID, TenantID: user.TenantID, Email: user.Email, Role: user.Role, SessionID: session.ID}
	detail := map[string]any{
		"expires_at": session.ExpiresAt, "ip": clientIP(r), "recovery_code_consumed": true,
	}
	// A break-glass session is not held to the workspace's IP allow-list
	// (middleware.go) -- it is the way back in when the list is wrong -- so
	// the record says when it was used from outside the list.
	if settings, err := s.db.IdentitySettingsFor(r.Context(), user.TenantID); err == nil &&
		!ipAllowed(settings.IPAllowlist, clientIP(r)) {
		detail["ip_allowlist_bypassed"] = true
	}
	s.auditOn(r, p, "session.break_glass", "session", session.ID.String(), detail)
	s.log.Warn("signed in via break-glass recovery code; the code is spent", "email", user.Email, "tenant", user.TenantID)

	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: SessionCookie, Value: token, Path: "/", Expires: session.ExpiresAt,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	writeJSON(w, r, http.StatusCreated, sessionResponse{
		UserID: user.ID.String(), TenantID: user.TenantID.String(),
		Email: user.Email, Role: user.Role, MayViewEvidence: user.MayViewEvidence,
		ExpiresAt: session.ExpiresAt, BreakGlass: true,
		RecoveryCodeConsumed: true,
		Next:                 "Save the SSO fix, which mints a new code",
	})
}

// handleOIDCFallback: POST /api/v1/auth/oidc/fallback, break-glass session
// only. Opens email-code sign-in to everyone in the tenant until a fixed
// SSO configuration is saved, or seven days, whichever is first.
func (s *Server) handleOIDCFallback(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if !p.BreakGlass || p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only a break-glass session can open the email-code fallback")
		return
	}
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "email sign-in is not configured")
		return
	}

	until := time.Now().Add(otpFallbackLifetime)
	if err := s.db.SetOTPFallback(r.Context(), p.TenantID, &until); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "auth.otp_fallback", "tenant", p.TenantID.String(), map[string]any{"until": until})
	writeJSON(w, r, http.StatusOK, map[string]any{"otp_fallback_until": until})
}

// pluralWord picks the noun for a count the caller prints itself.
func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
