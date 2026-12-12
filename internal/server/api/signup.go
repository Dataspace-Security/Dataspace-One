package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Self-serve workspace sign-up: a person with a work email creates a tenant
// for their organisation without an operator provisioning it. Three
// unauthenticated endpoints -- none of them has a tenant yet, which is the
// point -- behind Options.SelfServeSignup. The multi-tenant service turns
// it on with -signup; the private edition never does, since its one tenant
// is provisioned at install time and a sign-up form on it would be a way to
// mint a second.
//
// The shape follows the email-code sign-in next door (otp.go): a code is
// emailed, typed back, and the session cookie is set exactly as
// handleVerifyOTP sets it. The difference is what the code proves. A
// sign-in code proves the person can read an existing user's mailbox; a
// sign-up code proves they can read the mailbox they want a workspace
// owned by, before the workspace exists.

const (
	signupRequestRateLimitWindow = 5 * time.Minute
	signupRequestRateLimitMax    = 5
	// The verify budget mirrors otpVerifyRateLimitMax: a 6-digit code and a
	// per-sign-up cap of store.MaxSignupAttempts, with a per-source bound
	// on top so starting fresh sign-ups is not a way around the first one.
	signupVerifyRateLimitWindow = 15 * time.Minute
	signupVerifyRateLimitMax    = 10
	// Availability is checked on every keystroke in the slug field, so its
	// budget is an order of magnitude looser than the two that send mail or
	// guess codes. It still has one: a free lookup with no bound is an
	// enumeration oracle for which organisations have a workspace here.
	signupAvailabilityRateLimitWindow = 5 * time.Minute
	signupAvailabilityRateLimitMax    = 120
)

// signupRegions are the data regions a workspace can be created in -- the
// three the board offers, by their cloud region code. Where a tenant's
// events, evidence hashes and audit rows live; chosen once.
var signupRegions = map[string]bool{
	"ap-south-1":   true,
	"eu-central-1": true,
	"us-west-2":    true,
}

// signupPlans are what a trial can be started on. "trial" itself is the
// tenants.plan default for a tenant made any other way; a self-served one
// records which plan it is trialling.
var signupPlans = map[string]bool{
	"starter":    true,
	"team":       true,
	"enterprise": true,
}

// The consumer mailbox providers a workspace cannot be owned from. A
// workspace is an organisation's, and the board's own copy says why:
// "Anyone else from that domain will be able to ask to join" -- which only
// makes sense when the domain is an organisation's. Matched on the
// registrable domain of the address (isPersonalMailbox), so mail.yahoo.com
// is caught and outlook.acme.com -- a company's own host -- is not. The
// one list, in one place; the test next door holds the addresses it must
// and must not catch.
//
// personalMailboxDomains are exact registrable domains.
var personalMailboxDomains = map[string]bool{
	"gmail.com": true, "googlemail.com": true,
	"ymail.com": true, "rocketmail.com": true,
	"msn.com":    true,
	"icloud.com": true, "me.com": true, "mac.com": true,
	"proton.me": true, "protonmail.com": true, "protonmail.ch": true, "pm.me": true,
	"aol.com":      true,
	"mail.com":     true,
	"zoho.com":     true,
	"fastmail.com": true,
	"hey.com":      true,
	"tutanota.com": true, "tuta.io": true,
	"mail.ru": true,
	"qq.com":  true, "163.com": true, "126.com": true,
	"rediffmail.com": true,
}

// personalMailboxBrands are providers that run the same mailbox under a
// country TLD each -- yahoo.com, yahoo.co.in, yahoo.fr -- and so are matched
// on the first label of the registrable domain, whatever follows it.
var personalMailboxBrands = map[string]bool{
	"yahoo":   true,
	"outlook": true,
	"hotmail": true,
	"live":    true,
	"gmx":     true,
	"yandex":  true,
}

// countrySecondLevels are the labels under which country registries hand
// out names one level down (co.uk, com.au, co.in, ne.jp): a domain ending
// in one of these has a three-label registrable domain, not two. Enough of
// the public suffix list for a mailbox check; not a substitute for it.
var countrySecondLevels = map[string]bool{
	"co": true, "com": true, "net": true, "org": true, "edu": true, "gov": true,
	"ac": true, "ne": true, "or": true, "go": true,
}

// slugPattern is what a workspace address may look like once slugifySignup
// has normalised it: lower-case letters, digits and single hyphens, between
// 2 and 40 characters, neither end a hyphen. It is a DNS label, since the
// board shows it as `<slug>.dataspace.app`.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$`)

// slugifySignup normalises free text into a workspace address the same way
// the sign-up page does before asking whether it is available, so the two
// never disagree about what was asked for.
func slugifySignup(text string) string {
	var b strings.Builder
	lastHyphen := true // suppresses a leading hyphen
	for _, r := range strings.ToLower(strings.TrimSpace(text)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastHyphen = false
		default:
			if !lastHyphen {
				b.WriteByte('-')
				lastHyphen = true
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// isPersonalMailbox reports whether an address is at one of the consumer
// providers above: its registrable domain is on the exact list, or the
// first label of that registrable domain is one of the brands that exist
// under every country TLD.
func isPersonalMailbox(email string) bool {
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false
	}
	registrable := registrableDomain(domain)
	if personalMailboxDomains[registrable] {
		return true
	}
	brand, _, _ := strings.Cut(registrable, ".")
	return personalMailboxBrands[brand]
}

// registrableDomain is the part of a host someone could have registered:
// the last two labels, or the last three when the second-to-last is a
// country registry's second level (co.uk, com.au). Lower-cased, trailing
// dot dropped. A host with fewer labels is returned whole.
func registrableDomain(host string) string {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), ".")
	n := 2
	if len(labels) >= 3 && countrySecondLevels[labels[len(labels)-2]] && len(labels[len(labels)-1]) == 2 {
		n = 3
	}
	if len(labels) <= n {
		return strings.Join(labels, ".")
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// signupEnabled answers 404 when self-serve sign-up is off, and reports
// whether the handler may proceed. Not 403 or 503: a deployment that does
// not offer sign-up should look, to a probe, like one where the route does
// not exist -- the private edition has no reason to admit the feature is
// in the binary.
func (s *Server) signupEnabled(w http.ResponseWriter, r *http.Request) bool {
	if !s.selfServeSignup {
		writeError(w, r, http.StatusNotFound, "not found")
		return false
	}
	return true
}

// handleSignupAvailability says whether a workspace address is free and,
// when it is not, offers one that is.
//
// GET /api/v1/signup/availability?slug=acme
//
// It reveals that a tenant with that slug exists, which the sign-in page's
// handleAuthMethods already treats as acceptable: the slug is in the
// workspace's own URL, and anyone who starts the SSO flow learns it anyway.
func (s *Server) handleSignupAvailability(w http.ResponseWriter, r *http.Request) {
	if !s.signupEnabled(w, r) {
		return
	}
	if !s.checkOTPRateLimit(w, r, "signup-availability:", signupAvailabilityRateLimitWindow, signupAvailabilityRateLimitMax) {
		return
	}
	slug := slugifySignup(r.URL.Query().Get("slug"))
	if !slugPattern.MatchString(slug) {
		writeError(w, r, http.StatusBadRequest, "workspace address must be 2-40 letters, digits and hyphens")
		return
	}

	available, err := s.db.SlugAvailable(r.Context(), slug)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	resp := map[string]any{"slug": slug, "available": available}
	if !available {
		suggestion, err := s.suggestSlug(r, slug)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		resp["suggestion"] = suggestion
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// suggestSlug finds a free address near a taken one: a few readable
// suffixes first, then a short random one so the answer is never empty.
func (s *Server) suggestSlug(r *http.Request, slug string) (string, error) {
	base := slug
	if len(base) > 32 {
		base = strings.TrimRight(base[:32], "-")
	}
	for _, suffix := range []string{"-hq", "-team", "-2", "-3"} {
		candidate := base + suffix
		free, err := s.db.SlugAvailable(r.Context(), candidate)
		if err != nil {
			return "", err
		}
		if free {
			return candidate, nil
		}
	}
	return base + "-" + strings.ToLower(uuid.NewString()[:6]), nil
}

type signupBody struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	OrgName      string `json:"org_name"`
	Slug         string `json:"slug"`
	Region       string `json:"region"`
	Plan         string `json:"plan"`
	BillingCycle string `json:"billing_cycle"`
}

// handleSignup records a sign-up in flight and emails the code that will
// complete it.
//
// POST /api/v1/signup
//
// The response says nothing about whether the address already has an
// account somewhere -- a user in another tenant, an earlier sign-up -- the
// same discipline handleRequestOTP applies: this is unauthenticated and
// reachable by anyone, and it must not become a way to learn who is a
// customer. The refusals it does make are all about the request itself:
// a personal mailbox, a taken address, a region or plan that is not
// offered.
func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	if !s.signupEnabled(w, r) {
		return
	}
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "sign-up needs email configured")
		return
	}
	if !s.checkOTPRateLimit(w, r, "signup-request:", signupRequestRateLimitWindow, signupRequestRateLimitMax) {
		return
	}

	var req signupBody
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	s.beginSignup(w, r, req, store.Signup{})
}

// beginSignup is the rest of handleSignup, shared with the console's
// "Create workspace" (handleCreateWorkspace): the same checks, the same
// signups row, the same emailed code and lifetime, the same answer. extras
// carries the console-only fields (copy policies, test data); the public
// form passes none. The caller has already applied the sign-up gate, the
// mailer check and the request rate limit.
func (s *Server) beginSignup(w http.ResponseWriter, r *http.Request, req signupBody, extras store.Signup) {
	name := strings.TrimSpace(req.Name)
	orgName := strings.TrimSpace(req.OrgName)
	if name == "" || orgName == "" {
		writeError(w, r, http.StatusBadRequest, "name and organisation are required")
		return
	}
	if len(name) > 200 || len(orgName) > 200 {
		writeError(w, r, http.StatusBadRequest, "name and organisation must be 200 characters or fewer")
		return
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(req.Email))
	if err != nil || addr.Name != "" || len(addr.Address) > 320 {
		writeError(w, r, http.StatusBadRequest, "a valid work email is required")
		return
	}
	email := strings.ToLower(addr.Address)
	if isPersonalMailbox(email) {
		writeError(w, r, http.StatusBadRequest, "Personal mailboxes can't own a workspace. Use a company domain.")
		return
	}
	slug := slugifySignup(req.Slug)
	if slug == "" {
		slug = slugifySignup(orgName)
	}
	if !slugPattern.MatchString(slug) {
		writeError(w, r, http.StatusBadRequest, "workspace address must be 2-40 letters, digits and hyphens")
		return
	}
	if !signupRegions[req.Region] {
		writeError(w, r, http.StatusBadRequest, "region must be one of ap-south-1, eu-central-1, us-west-2")
		return
	}
	if !signupPlans[req.Plan] {
		writeError(w, r, http.StatusBadRequest, "plan must be one of starter, team, enterprise")
		return
	}
	cycle := req.BillingCycle
	if cycle == "" {
		cycle = "monthly"
	}
	if cycle != "monthly" && cycle != "yearly" {
		writeError(w, r, http.StatusBadRequest, "billing cycle must be monthly or yearly")
		return
	}

	available, err := s.db.SlugAvailable(r.Context(), slug)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !available {
		writeError(w, r, http.StatusConflict, "that workspace address is taken")
		return
	}

	code, err := randomOTPCode()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	signup, err := s.db.CreateSignup(r.Context(), store.Signup{
		Email: email, Name: name, OrgName: orgName, Slug: slug,
		Region: req.Region, Plan: req.Plan, BillingCycle: cycle,
		CopyPoliciesFrom: extras.CopyPoliciesFrom, CopyRequestedBy: extras.CopyRequestedBy,
		TestData: extras.TestData,
	}, hashOTPCode(code), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	body := fmt.Sprintf(
		"Your DSS ONE sign-up code is %s.\n\n"+
			"Enter it to finish creating the %s workspace. It expires in %d minutes. "+
			"If you did not start a sign-up, you can ignore this email.",
		code, orgName, int(store.SignupLifetime.Minutes()))
	if err := s.mailer.Send(r.Context(), email, "Your DSS ONE sign-up code", body); err != nil {
		// Unlike a sign-in code, there is nothing to hide here: the person
		// is waiting on this email and should know it did not go out.
		s.log.Warn("could not send a sign-up code", "err", err, "signup", signup.ID)
		writeError(w, r, http.StatusBadGateway, "the sign-up code could not be emailed; try again")
		return
	}

	writeJSON(w, r, http.StatusCreated, map[string]any{
		"signup_id":  signup.ID.String(),
		"slug":       slug,
		"expires_at": signup.ExpiresAt,
	})
}

type signupVerifyBody struct {
	SignupID string `json:"signup_id"`
	Code     string `json:"code"`
}

// handleSignupVerify checks the emailed code and, if it verifies, makes the
// workspace and signs its owner in -- the tenant, its owner and the first
// session in one transaction (store.CompleteSignup), the cookie set exactly
// as handleVerifyOTP sets it, and the audit log of the new tenant opened
// with the two rows that explain how it came to exist.
//
// POST /api/v1/signup/verify
func (s *Server) handleSignupVerify(w http.ResponseWriter, r *http.Request) {
	if !s.signupEnabled(w, r) {
		return
	}
	if !s.checkOTPRateLimit(w, r, "signup-verify:", signupVerifyRateLimitWindow, signupVerifyRateLimitMax) {
		return
	}

	var req signupVerifyBody
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	code := strings.TrimSpace(req.Code)
	signupID, err := uuid.Parse(strings.TrimSpace(req.SignupID))
	if err != nil || code == "" {
		writeError(w, r, http.StatusBadRequest, "signup_id and code are required")
		return
	}
	// The same budget again, per sign-up rather than per source: the
	// per-source key is only as good as clientIP, and a caller who can
	// rotate it should not get a fresh ten guesses at this code each time.
	// Belt to the store's own braces (MaxSignupAttempts spends the sign-up
	// after five wrong codes); this one also bounds the work a spent
	// sign-up is made to do.
	if !s.checkAttemptBudget(w, r, "signup-verify:"+signupID.String(), signupVerifyRateLimitWindow, signupVerifyRateLimitMax) {
		return
	}

	now := time.Now()
	result, err := s.db.CompleteSignup(r.Context(), signupID, hashOTPCode(code), r.UserAgent(), clientIP(r), now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrSignupInvalid):
			writeError(w, r, http.StatusUnauthorized, "invalid code")
		case errors.Is(err, store.ErrSlugTaken):
			writeError(w, r, http.StatusConflict, "that workspace address was taken while you were verifying; start again with another")
		default:
			s.fail(w, r, err)
		}
		return
	}

	owner := result.Owner
	p := tenancy.Principal{
		UserID: owner.ID, TenantID: owner.TenantID, Email: owner.Email,
		Role: owner.Role, MayViewEvidence: owner.MayViewEvidence,
		SessionID: result.Session.ID,
	}
	s.auditOn(r, p, "tenant.create", "tenant", result.Tenant.ID.String(), map[string]any{
		"slug": result.Tenant.Slug, "name": result.Tenant.Name,
		"region": result.Signup.Region, "plan": result.Signup.Plan,
		"billing_cycle": result.Signup.BillingCycle, "source": "self-serve",
	})
	s.auditOn(r, p, "user.create", "user", owner.ID.String(), map[string]any{
		"email": owner.Email, "role": owner.Role, "source": "self-serve",
	})

	s.afterSignupExtras(r, p, result)

	s.log.Info("workspace created by sign-up", "tenant", result.Tenant.ID, "slug", result.Tenant.Slug,
		"email", owner.Email, "region", result.Signup.Region, "plan", result.Signup.Plan)

	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name:     SessionCookie,
		Value:    result.Token,
		Path:     "/",
		Expires:  result.Session.ExpiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})

	writeJSON(w, r, http.StatusCreated, sessionResponse{
		UserID: owner.ID.String(), TenantID: owner.TenantID.String(),
		Email: owner.Email, Role: owner.Role,
		MayViewEvidence: owner.MayViewEvidence, ExpiresAt: result.Session.ExpiresAt,
	})
}
