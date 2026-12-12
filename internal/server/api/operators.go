package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The platform operator: the person who runs the deployment. They sign in with
// an emailed code, and what they then see and change is the platform plane
// (/api/v1/platform/*) -- the same API the shared platform token reaches, so a
// script and the operator console are two clients of one surface, with one
// audit chain.
//
// Who is an operator is a server setting (-platform-operators), not data: no
// tenant owner or admin can grant it, an operator's address is never a user of
// any tenant, and taking an address out of the setting ends that person's
// access on their very next request, whatever session they hold.

// OperatorCookie carries an operator's session. Strict same-site and scoped to
// the platform path: the tenant console's own cookie is a different cookie on
// a different path, so neither can stand in for the other.
const OperatorCookie = "dlp_operator"

const operatorCookiePath = "/api/v1/platform"

// platformActorKey carries who the authorised platform request is, so the audit
// row names a person rather than "platform" whenever one signed in.
type platformActorKey struct{}

// platformActor is the actor of an authorised platform request: the operator's
// address, or "platform" for the shared token.
func platformActor(r *http.Request) string {
	if v, ok := r.Context().Value(platformActorKey{}).(string); ok && v != "" {
		return v
	}
	return "platform"
}

// isOperatorRequest is true when the request was authorised by an operator's
// own session rather than the shared token.
func isOperatorRequest(r *http.Request) bool { return platformActor(r) != "platform" }

// normaliseOperators lower-cases and de-duplicates the configured addresses.
func normaliseOperators(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, e := range in {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			out[e] = true
		}
	}
	return out
}

// operatorSessionFromRequest resolves the operator cookie to a live session
// whose address is still on the operator list.
func (s *Server) operatorSessionFromRequest(r *http.Request) (store.OperatorSession, bool) {
	c, err := r.Cookie(OperatorCookie)
	if err != nil || c.Value == "" || len(s.platformOperators) == 0 {
		return store.OperatorSession{}, false
	}
	sess, err := s.db.LookupOperatorSession(r.Context(), c.Value, time.Now())
	if err != nil || !s.platformOperators[sess.Email] {
		return store.OperatorSession{}, false
	}
	return sess, true
}

// auditPlatformAs records an act on the platform chain under an explicit actor,
// for the sign-in and sign-out acts that happen before a request is authorised.
func (s *Server) auditPlatformAs(r *http.Request, actor, action string, detail map[string]any) {
	body := []byte("{}")
	if detail != nil {
		if m, err := json.Marshal(detail); err == nil {
			body = m
		}
	}
	if _, err := s.db.AppendPlatformAudit(r.Context(), store.PlatformAuditEntry{
		Actor: actor, Action: action, TargetType: "operator", TargetID: actor, Detail: body,
	}); err != nil {
		s.log.Warn("could not write platform audit entry", "action", action, "err", err)
	}
}

// --- Sign-in ---------------------------------------------------------------

type operatorEmailBody struct {
	Email string `json:"email"`
	Code  string `json:"code,omitempty"`
}

// operatorSignInReady answers 503 when the deployment cannot offer operator
// sign-in at all: no operators configured, or no way to mail them a code.
func (s *Server) operatorSignInReady(w http.ResponseWriter, r *http.Request) bool {
	if len(s.platformOperators) == 0 {
		writeError(w, r, http.StatusServiceUnavailable, "platform operator sign-in is not configured")
		return false
	}
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "email sign-in is not configured")
		return false
	}
	return true
}

// handleOperatorRequestCode: POST /api/v1/platform/auth/request {email}. Emails
// a code when the address is an operator. The answer is the same whichever way
// that turns out: this endpoint is open to anyone, and must not say who runs
// the deployment.
func (s *Server) handleOperatorRequestCode(w http.ResponseWriter, r *http.Request) {
	if !s.operatorSignInReady(w, r) {
		return
	}
	if !s.checkOTPRateLimit(w, r, "operator-request:", otpRequestRateLimitWindow, otpRequestRateLimitMax) {
		return
	}
	var body operatorEmailBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		writeError(w, r, http.StatusBadRequest, "email is required")
		return
	}
	if s.platformOperators[email] {
		s.sendOperatorCode(r.Context(), email)
	} else {
		s.log.Info("operator code requested for an address that is not an operator")
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sent": true})
}

func (s *Server) sendOperatorCode(ctx context.Context, email string) {
	code, hash, err := store.NewOperatorCode()
	if err != nil {
		s.log.Error("could not generate an operator code", "err", err)
		return
	}
	if err := s.db.CreateOperatorCode(ctx, email, hash, time.Now()); err != nil {
		s.log.Error("could not store an operator code", "err", err)
		return
	}
	msg := fmt.Sprintf(
		"Your DSS ONE platform operator sign-in code is %s.\n\n"+
			"It expires in %d minutes. It gives access to every workspace's plan, prices and "+
			"access. If you did not request it, do not use it; tell the deployment's owner.",
		code, int(store.OTPLifetime.Minutes()))
	if err := s.mailer.Send(ctx, email, "Your DSS ONE platform sign-in code", msg); err != nil {
		s.log.Warn("could not send an operator code", "err", err)
		return
	}
	s.log.Info("operator sign-in code emailed", "email", email)
}

// handleOperatorVerifyCode: POST /api/v1/platform/auth/verify {email, code}.
func (s *Server) handleOperatorVerifyCode(w http.ResponseWriter, r *http.Request) {
	if !s.operatorSignInReady(w, r) {
		return
	}
	if !s.checkOTPRateLimit(w, r, "operator-verify:", otpVerifyRateLimitWindow, otpVerifyRateLimitMax) {
		return
	}
	var body operatorEmailBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	code := strings.TrimSpace(body.Code)
	if email == "" || code == "" {
		writeError(w, r, http.StatusBadRequest, "email and code are required")
		return
	}
	// A non-operator gets exactly the answer a wrong code gets.
	if !s.platformOperators[email] {
		writeError(w, r, http.StatusUnauthorized, "invalid code")
		return
	}
	now := time.Now()
	if err := s.db.VerifyOperatorCode(r.Context(), email, store.HashOperatorCode(code), now); err != nil {
		if errors.Is(err, store.ErrOTPInvalid) {
			writeError(w, r, http.StatusUnauthorized, "invalid code")
			return
		}
		s.fail(w, r, err)
		return
	}
	sess, token, err := s.db.CreateOperatorSession(r.Context(), email, r.UserAgent(), clientIP(r), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAs(r, email, "platform.operator.sign_in", map[string]any{"ip": clientIP(r)})
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: OperatorCookie, Value: token, Path: operatorCookiePath,
		Expires: sess.ExpiresAt, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: requestIsHTTPS(r),
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{"email": email, "expires_at": sess.ExpiresAt})
}

// handleOperatorMe: GET /api/v1/platform/auth/me. Who is signed in, or 401.
func (s *Server) handleOperatorMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.operatorSessionFromRequest(r)
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "not signed in as a platform operator")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"email": sess.Email, "expires_at": sess.ExpiresAt})
}

// handleOperatorSignOut: POST /api/v1/platform/auth/logout.
func (s *Server) handleOperatorSignOut(w http.ResponseWriter, r *http.Request) {
	if !sameOriginRequest(r) {
		writeError(w, r, http.StatusForbidden, "cross-origin request refused")
		return
	}
	if sess, ok := s.operatorSessionFromRequest(r); ok {
		if err := s.db.RevokeOperatorSession(r.Context(), sess.ID, time.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
		s.auditPlatformAs(r, sess.Email, "platform.operator.sign_out", nil)
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: OperatorCookie, Value: "", Path: operatorCookiePath, MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestIsHTTPS(r),
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"signed_out": true})
}

// --- Workspaces -------------------------------------------------------------

type pricesJSON struct {
	PerDevice *billing.PerDevicePrice `json:"per_device"`
	Features  map[string]int64        `json:"features"`
	Note      string                  `json:"note"`
}

func pricesView(sheet billing.CustomPrices) *pricesJSON {
	if sheet.Empty() && sheet.Note == "" {
		return nil
	}
	f := sheet.Features
	if f == nil {
		f = map[string]int64{}
	}
	return &pricesJSON{PerDevice: sheet.PerDevice, Features: f, Note: sheet.Note}
}

func operatorTenantView(t store.OperatorTenant) (map[string]any, error) {
	sheet, err := billing.ParseCustomPrices(t.CustomPrices)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id": t.ID, "slug": t.Slug, "name": t.Name, "edition": t.Edition,
		"region": t.Region, "created_at": t.CreatedAt,
		"plan": t.Plan, "cycle": t.Cycle, "seat_limit": t.SeatLimit,
		"trial_ends_at": t.TrialEndsAt, "period_ends_at": t.PeriodEndsAt,
		"suspended": t.SuspendedAt != nil, "suspended_at": t.SuspendedAt,
		"suspended_reason": t.SuspendedReason, "dunning_state": t.DunningState,
		"data_residency": t.DataResidency,
		"users":          t.Users, "devices": t.Devices,
		"negotiated": pricesView(sheet) != nil, "custom_prices": pricesView(sheet),
	}, nil
}

// handlePlatformListTenants: GET /api/v1/platform/tenants. Every workspace with
// its commercial and lifecycle facts, and counts of users and devices -- the
// size of the thing, never what is in it.
func (s *Server) handlePlatformListTenants(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	rows, err := s.db.ListOperatorTenants(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		v, err := operatorTenantView(t)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tenants": out, "plans": planCatalogueJSON()})
}

// handlePlatformGetTenant: GET /api/v1/platform/tenants/{slug}. One workspace,
// with its entitlements and the paid features each product sells, so a console
// can show what is on and what could be.
func (s *Server) handlePlatformGetTenant(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	t, err := s.db.OperatorTenantBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	view, err := operatorTenantView(t)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ents, err := s.db.TenantEntitlements(r.Context(), t.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	entitlements := map[string]any{}
	for _, product := range billing.Products() {
		row := map[string]any{"allowed_features": []string{}, "seats": 0}
		for _, e := range ents {
			if e.Product == string(product) {
				row = map[string]any{"allowed_features": e.AllowedFeatures, "seats": e.Seats}
			}
		}
		paid := []string{}
		for _, f := range billing.PaidFeatures(product) {
			paid = append(paid, string(f))
		}
		row["paid_features"] = paid
		entitlements[string(product)] = row
	}
	view["entitlements"] = entitlements
	// While the trial is live every product resolves every paid feature (see
	// billing.TrialAllowed), whatever is stored. The console shows that, not the
	// stored grants, so the panel never says a trial lacks what it is using.
	view["trial_live"] = billing.TrialActive(t.Plan, t.TrialEndsAt, time.Now())
	view["plans"] = planCatalogueJSON()
	writeJSON(w, r, http.StatusOK, view)
}

type planChangeBody struct {
	Plan      string `json:"plan"`
	Cycle     string `json:"cycle"`
	SeatLimit int    `json:"seat_limit"`
	Reason    string `json:"reason,omitempty"`
}

// handlePlatformSetPlan: PUT /api/v1/platform/tenants/{slug}/plan {plan, cycle,
// seat_limit}. The operator's own change of a workspace's subscription: no
// payment is taken and no invoice is issued here -- the next billing pass
// invoices what the workspace now is, at its negotiated price when it has one.
func (s *Server) handlePlatformSetPlan(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	var body planChangeBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	plan := strings.TrimSpace(body.Plan)
	cycle := strings.TrimSpace(body.Cycle)
	if _, ok := billing.Find(plan); !ok && plan != billing.PlanTrial && plan != billing.PlanCancelled {
		writeError(w, r, http.StatusBadRequest, "unknown plan")
		return
	}
	if !billing.ValidCycle(cycle) {
		writeError(w, r, http.StatusBadRequest, "cycle must be monthly or yearly")
		return
	}
	if body.SeatLimit < 0 || body.SeatLimit > 1_000_000 {
		writeError(w, r, http.StatusBadRequest, "seat_limit must be between 0 and 1,000,000")
		return
	}
	t, err := s.db.OperatorTenantBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	cur, err := s.db.BillingState(r.Context(), t.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := cur
	next.Plan, next.Cycle, next.SeatLimit = plan, cycle, body.SeatLimit
	next.PendingPlan = nil
	next.CancelAtPeriodEnd = false
	if _, paid := billing.Find(plan); paid {
		// A paid plan needs a period to run; keep the one it has.
		if next.PeriodEndsAt == nil {
			end := billing.NextPeriodEnd(time.Now(), cycle)
			next.PeriodEndsAt = &end
		}
	} else {
		next.PeriodEndsAt = nil
	}
	if err := s.db.SetBillingState(r.Context(), t.ID, next); err != nil {
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(t.ID)
	actor := platformActor(r)
	if cur.Plan != plan {
		if _, err := s.db.RecordPlanChange(r.Context(), t.ID, store.PlanChange{
			FromPlan: cur.Plan, ToPlan: plan, EffectiveAt: time.Now(), Actor: actor, Reason: "platform operator",
		}); err != nil {
			s.log.Warn("could not record a plan change", "err", err)
		}
	}
	detail := map[string]any{
		"tenant": t.Slug, "from_plan": cur.Plan, "plan": plan,
		"from_cycle": cur.Cycle, "cycle": cycle,
		"from_seat_limit": cur.SeatLimit, "seat_limit": body.SeatLimit,
	}
	if reason := strings.TrimSpace(body.Reason); reason != "" {
		detail["reason"] = reason
	}
	s.auditPlatformAct(r, "platform.plan.set", "tenant", t.ID.String(), &t.ID, detail)
	s.auditAsPlatform(r, t.ID, "platform.plan.set", detail)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"tenant": t.Slug, "plan": plan, "cycle": cycle, "seat_limit": body.SeatLimit,
	})
}

// handlePlatformSetPricing: PUT /api/v1/platform/tenants/{slug}/pricing
// {per_device:{monthly_paise,yearly_paise}, features:{"product/feature":paise},
// note}. Replaces the workspace's negotiated prices; an empty body returns it to
// list prices. Refused on-prem, where the signed licence prices everything.
func (s *Server) handlePlatformSetPricing(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	var sheet billing.CustomPrices
	if err := decodeJSON(w, r, &sheet); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	sheet.Note = strings.TrimSpace(sheet.Note)
	if err := sheet.Validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "billing: invalid negotiated prices: "))
		return
	}
	s.storePricing(w, r, sheet)
}

// handlePlatformClearPricing: DELETE /api/v1/platform/tenants/{slug}/pricing.
func (s *Server) handlePlatformClearPricing(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	s.storePricing(w, r, billing.CustomPrices{})
}

func (s *Server) storePricing(w http.ResponseWriter, r *http.Request, sheet billing.CustomPrices) {
	t, err := s.db.OperatorTenantBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	raw, err := sheet.Marshal()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetTenantCustomPrices(r.Context(), t.ID, raw); err != nil {
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(t.ID)
	action := "platform.pricing.set"
	if sheet.Empty() && sheet.Note == "" {
		action = "platform.pricing.clear"
	}
	prior, _ := billing.ParseCustomPrices(t.CustomPrices)
	s.auditPlatformAct(r, action, "tenant", t.ID.String(), &t.ID, map[string]any{
		"tenant": t.Slug, "from": pricesView(prior), "to": pricesView(sheet),
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"tenant": t.Slug, "custom_prices": pricesView(sheet)})
}

// --- Entering a workspace ---------------------------------------------------

type enterBody struct {
	Reason string `json:"reason"`
}

// minEnterReason is the shortest reason accepted for entering a workspace: a
// sentence, not a keystroke.
const minEnterReason = 10

// handlePlatformEnterTenant: POST /api/v1/platform/tenants/{slug}/enter
// {reason}. Signs the operator into the workspace as its platform-support user
// for an hour -- an administrator without evidence access -- so support is done
// in the workspace's own console, as the workspace's own role model sees it.
//
// Only while the workspace's owner has granted support access (0127): without
// a live grant the entry is refused (403 support_access_not_granted) and the
// refusal audited on both chains, and the session lasts no longer than the
// grant -- ending early if the owner revokes it (store.LookupSession).
//
// Always audited, on both chains: the platform chain names the operator and the
// reason, and the workspace's own audit log shows its owners that Dataspace
// support entered, who, why and until when. Only an operator's own session can
// do it -- the shared token names nobody, and access to a customer's workspace
// must name a person.
func (s *Server) handlePlatformEnterTenant(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if !isOperatorRequest(r) {
		writeError(w, r, http.StatusForbidden, "entering a workspace needs a signed-in platform operator")
		return
	}
	var body enterBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) < minEnterReason || len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("a reason of %d to 500 characters is required", minEnterReason))
		return
	}
	t, err := s.db.OperatorTenantBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	// The owner's grant comes first: without a live one nothing is created
	// in the workspace, and the refusal is on both chains like an entry.
	operator := platformActor(r)
	now := time.Now()
	grant, err := s.db.GetSupportAccess(r.Context(), t.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !grant.ActiveAt(now) {
		detail := map[string]any{
			"tenant": t.Slug, "operator": operator, "reason": reason, "refused": "no_support_grant",
		}
		s.auditPlatformAct(r, "platform.tenant.enter_refused", "tenant", t.ID.String(), &t.ID, detail)
		s.auditAsPlatform(r, t.ID, "platform.support.enter_refused", detail)
		writeErrorCode(w, r, http.StatusForbidden, "support_access_not_granted", noSupportGrantMsg, nil)
		return
	}
	user, err := s.db.EnsureSupportUser(r.Context(), t.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if user.Disabled {
		writeError(w, r, http.StatusConflict, "this workspace has turned off platform support access")
		return
	}
	session, token, err := s.db.CreateSupportSession(r.Context(), t.ID, user.ID, r.UserAgent(), clientIP(r), now, *grant.ExpiresAt)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{
		"tenant": t.Slug, "operator": operator, "reason": reason, "expires_at": session.ExpiresAt,
		"grant_expires_at": grant.ExpiresAt,
	}
	s.auditPlatformAct(r, "platform.tenant.enter", "tenant", t.ID.String(), &t.ID, detail)
	s.auditAsPlatform(r, t.ID, "platform.support.enter", detail)
	s.log.Info("platform operator entered a workspace", "operator", operator, "tenant", t.Slug)

	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name: SessionCookie, Value: token, Path: "/", Expires: session.ExpiresAt,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"tenant": t.Slug, "expires_at": session.ExpiresAt,
	})
}
