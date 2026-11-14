package api_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Self-serve workspace sign-up: a tenant, its owner and a session made
// from nothing but a work email and a code typed back.

func newSignupFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) { o.SelfServeSignup = true })
}

// signupBody is a valid sign-up for a slug no other test can have taken.
func signupBody(slug string) map[string]any {
	return map[string]any{
		"name": "Samiran Roy", "email": "samiran@" + slug + ".example",
		"org_name": "Acme India", "slug": slug,
		"region": "ap-south-1", "plan": "team", "billing_cycle": "yearly",
	}
}

// signupGet is otpPost's shape for the availability check: a fresh source
// address per call, so its per-source budget is never shared across tests.
func (f *fixture) signupGet(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func freshSlug() string {
	return "ws-" + strings.ToLower(uuid.NewString()[:8])
}

// startSignup posts a sign-up and returns its id and the emailed code --
// read out of the mailer the way the person reads their inbox.
func (f *fixture) startSignup(t *testing.T, slug string) (id, code string) {
	t.Helper()
	rec := f.otpPost(t, "/api/v1/signup", signupBody(slug))
	if rec.Code != http.StatusCreated {
		t.Fatalf("signup status = %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	id, _ = body["signup_id"].(string)
	if id == "" {
		t.Fatalf("no signup_id in %v", body)
	}
	sent, ok := f.mailer.last()
	if !ok {
		t.Fatal("no code was emailed")
	}
	if sent.To != "samiran@"+slug+".example" {
		t.Errorf("code sent to %q, want the sign-up address", sent.To)
	}
	return id, extractCode(t, sent.Body)
}

// TestSignupIsOffByDefault: with the flag off every sign-up route is a 404
// -- indistinguishable from a route that does not exist -- and the sign-in
// page is told not to offer it.
func TestSignupIsOffByDefault(t *testing.T) {
	f := newFixture(t)

	if rec := f.signupGet(t, "/api/v1/signup/availability?slug=acme"); rec.Code != http.StatusNotFound {
		t.Errorf("availability status = %d, want 404", rec.Code)
	}
	if rec := f.otpPost(t, "/api/v1/signup", signupBody(freshSlug())); rec.Code != http.StatusNotFound {
		t.Errorf("signup status = %d, want 404", rec.Code)
	}
	if rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": uuid.NewString(), "code": "123456"}); rec.Code != http.StatusNotFound {
		t.Errorf("verify status = %d, want 404", rec.Code)
	}
	if f.mailer.count() != 0 {
		t.Errorf("mailer sent %d messages with sign-up off", f.mailer.count())
	}

	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods", "").Body)
	if methods["signup"] != false {
		t.Errorf("auth methods signup = %v, want false", methods["signup"])
	}
}

func TestAuthMethodsReportsSignupWhenEnabled(t *testing.T) {
	f := newSignupFixture(t)
	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods", "").Body)
	if methods["signup"] != true {
		t.Errorf("auth methods signup = %v, want true", methods["signup"])
	}
}

func TestSignupRefusesAPersonalMailbox(t *testing.T) {
	f := newSignupFixture(t)

	for _, email := range []string{"someone@gmail.com", "someone@Yahoo.co.in", "me@proton.me", "me@outlook.com"} {
		body := signupBody(freshSlug())
		body["email"] = email
		rec := f.otpPost(t, "/api/v1/signup", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400: %s", email, rec.Code, rec.Body)
		}
		if msg, _ := decode(t, rec.Body)["error"].(string); !strings.Contains(msg, "Personal mailboxes") {
			t.Errorf("%s: error = %q, want the personal-mailbox message", email, msg)
		}
	}
	if f.mailer.count() != 0 {
		t.Errorf("mailer sent %d messages for refused sign-ups", f.mailer.count())
	}
}

func TestSignupValidatesRegionPlanAndSlug(t *testing.T) {
	f := newSignupFixture(t)

	cases := map[string]map[string]any{
		"region": {"region": "ap-southeast-9"},
		"plan":   {"plan": "free"},
		"slug":   {"slug": "x"},
		"cycle":  {"billing_cycle": "weekly"},
		"email":  {"email": "not-an-address"},
		"name":   {"name": "  "},
	}
	for label, over := range cases {
		body := signupBody(freshSlug())
		for k, v := range over {
			body[k] = v
		}
		if rec := f.otpPost(t, "/api/v1/signup", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400: %s", label, rec.Code, rec.Body)
		}
	}
}

// TestSignupRefusesATakenSlug: a slug an existing tenant holds is refused
// up front, and the availability check says the same thing with a
// suggestion the caller could use instead.
func TestSignupRefusesATakenSlug(t *testing.T) {
	f := newSignupFixture(t)
	// The fixture's own tenants carry a uuid in their slug, longer than a
	// sign-up may ask for; this one is short enough to be asked for.
	taken := freshSlug()
	if _, err := f.env.DB.CreateTenant(t.Context(), taken, "Taken", "saas"); err != nil {
		t.Fatal(err)
	}

	rec := f.otpPost(t, "/api/v1/signup", signupBody(taken))
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409: %s", rec.Code, rec.Body)
	}

	avail := decode(t, f.signupGet(t, "/api/v1/signup/availability?slug="+taken).Body)
	if avail["available"] != false {
		t.Errorf("available = %v for an existing tenant's slug, want false", avail["available"])
	}
	suggestion, _ := avail["suggestion"].(string)
	if suggestion == "" || suggestion == taken {
		t.Errorf("suggestion = %q, want a different, free address", suggestion)
	}
	if ok, err := f.env.DB.SlugAvailable(t.Context(), suggestion); err != nil || !ok {
		t.Errorf("suggested slug %q is not available (ok=%v err=%v)", suggestion, ok, err)
	}

	free := decode(t, f.signupGet(t, "/api/v1/signup/availability?slug=Acme%20India").Body)
	if free["available"] != true || free["slug"] != "acme-india" {
		t.Errorf("free slug answer = %v, want available true and the slugified address", free)
	}
}

// TestSignupVerifyCreatesTheWorkspaceAndSignsTheOwnerIn: the happy path,
// end to end -- the tenant with its region and plan, the owner, the cookie
// that already works against the session endpoint, and the audit rows
// that explain how the tenant came to exist.
func TestSignupVerifyCreatesTheWorkspaceAndSignsTheOwnerIn(t *testing.T) {
	f := newSignupFixture(t)
	slug := freshSlug()
	id, code := f.startSignup(t, slug)

	rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": code})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify status = %d: %s", rec.Code, rec.Body)
	}
	cookie := findCookie(rec.Result().Cookies(), api.SessionCookie)
	if cookie == nil {
		t.Fatal("no session cookie was set")
	}
	body := decode(t, rec.Body)
	if body["email"] != "samiran@"+slug+".example" || body["role"] != "owner" {
		t.Errorf("session = %v, want the owner's email and role", body)
	}

	// The cookie is a working session.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(cookie)
	who := httptest.NewRecorder()
	f.server.ServeHTTP(who, req)
	if who.Code != http.StatusOK {
		t.Fatalf("session lookup with the new cookie: status = %d: %s", who.Code, who.Body)
	}
	tenantID, _ := decode(t, who.Body)["tenant_id"].(string)

	var (
		region, plan, cycle, name string
		seats                     int
		trialEnds                 time.Time
		pendingPlan               *string
	)
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select name, region, plan, billing_cycle, seat_limit, trial_ends_at, pending_plan
		from tenants where id = $1 and slug = $2`, tenantID, slug,
	).Scan(&name, &region, &plan, &cycle, &seats, &trialEnds, &pendingPlan); err != nil {
		t.Fatalf("read the new tenant: %v", err)
	}
	// A sign-up is a trial *of* the chosen plan: plan stays "trial" until the
	// owner converts, and the chosen plan waits in pending_plan.
	if name != "Acme India" || region != "ap-south-1" || plan != "trial" || cycle != "yearly" || seats != 25 {
		t.Errorf("tenant = %s/%s/%s/%s/%d, want Acme India/ap-south-1/trial/yearly/25", name, region, plan, cycle, seats)
	}
	if pendingPlan == nil || *pendingPlan != "team" {
		t.Errorf("pending_plan = %v, want team (the plan this trial is of)", pendingPlan)
	}
	if until := time.Until(trialEnds); until < 13*24*time.Hour || until > 15*24*time.Hour {
		t.Errorf("trial ends in %v, want about 14 days", until)
	}

	var displayName string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select display_name from users where tenant_id = $1 and role = 'owner'`, tenantID,
	).Scan(&displayName); err != nil {
		t.Fatalf("read the owner: %v", err)
	}
	if displayName != "Samiran Roy" {
		t.Errorf("owner display name = %q, want Samiran Roy", displayName)
	}

	for _, action := range []string{"tenant.create", "user.create"} {
		var n int
		if err := f.env.AdminConn(t).QueryRow(t.Context(),
			`select count(*) from audit_log where tenant_id = $1 and action = $2`, tenantID, action,
		).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%s audit rows = %d, want 1", action, n)
		}
	}
}

func TestSignupVerifyRejectsTheWrongCodeAndBurnsAfterFive(t *testing.T) {
	f := newSignupFixture(t)
	id, code := f.startSignup(t, freshSlug())

	wrong := "000000"
	if wrong == code {
		wrong = "000001"
	}
	for i := 0; i < 5; i++ {
		rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": wrong})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: status = %d, want 401: %s", i, rec.Code, rec.Body)
		}
		if findCookie(rec.Result().Cookies(), api.SessionCookie) != nil {
			t.Fatal("a session cookie was set for a wrong code")
		}
	}
	rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": code})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("correct code after five wrong ones: status = %d, want 401 -- the sign-up is spent", rec.Code)
	}
}

// The verify budget is also counted per sign-up: a caller who names a new
// source on every request still gets ten tries at one code, not ten per
// address. otpPost picks a fresh source each call, so the per-source
// counter never trips here and the 429 can only be the per-sign-up one.
func TestSignupVerifyIsThrottledPerSignupNotOnlyPerSource(t *testing.T) {
	f := newSignupFixture(t)
	id, code := f.startSignup(t, freshSlug())

	wrong := "000000"
	if wrong == code {
		wrong = "000001"
	}
	for i := 1; i <= 10; i++ {
		rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": wrong})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d from a fresh source: status = %d, want 401: %s", i, rec.Code, rec.Body)
		}
	}
	rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": code})
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("eleventh attempt from an eleventh source: status = %d, want 429: %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 carries no Retry-After")
	}
}

func TestSignupCodeCannotMakeTwoWorkspaces(t *testing.T) {
	f := newSignupFixture(t)
	id, code := f.startSignup(t, freshSlug())

	first := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": code})
	if first.Code != http.StatusCreated {
		t.Fatalf("first verify status = %d: %s", first.Code, first.Body)
	}
	second := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": id, "code": code})
	if second.Code != http.StatusUnauthorized {
		t.Errorf("second verify status = %d, want 401", second.Code)
	}
}

// TestSignupSlugRaceLosesCleanly: two sign-ups for the same address can both
// be started -- neither holds the slug until it verifies -- and the second
// to verify is told the address went, rather than being given a tenant
// with a different one.
func TestSignupSlugRaceLosesCleanly(t *testing.T) {
	f := newSignupFixture(t)
	slug := freshSlug()
	idA, codeA := f.startSignup(t, slug)
	idB, codeB := f.startSignup(t, slug)

	if rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": idA, "code": codeA}); rec.Code != http.StatusCreated {
		t.Fatalf("first verify status = %d: %s", rec.Code, rec.Body)
	}
	rec := f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": idB, "code": codeB})
	if rec.Code != http.StatusConflict {
		t.Errorf("second verify status = %d, want 409: %s", rec.Code, rec.Body)
	}

	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `select count(*) from tenants where slug = $1`, slug).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d tenants hold %q, want exactly 1", n, slug)
	}
}

// TestSignupNeedsAMailer: enabled but with no SMTP relay, sign-up says so
// rather than recording a sign-up nobody can complete.
func TestSignupNeedsAMailer(t *testing.T) {
	env := storetest.Start(t)
	server := api.New(env.DB, api.Options{SelfServeSignup: true, Log: slog.New(slog.DiscardHandler)})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/signup",
		strings.NewReader(`{"name":"S","email":"s@acme.example","org_name":"Acme","slug":"acme-nomail","region":"ap-south-1","plan":"team"}`))
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503: %s", rec.Code, rec.Body)
	}
	if msg, _ := decode(t, rec.Body)["error"].(string); msg != "sign-up needs email configured" {
		t.Errorf("error = %q", msg)
	}
}

func TestSignupRequestIsRateLimited(t *testing.T) {
	f := newSignupFixture(t)
	source := "test-" + uuid.NewString()

	limited := false
	for i := 0; i < 20; i++ {
		rec := f.otpPostFrom(t, "/api/v1/signup", source, signupBody(freshSlug()))
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if rec.Code != http.StatusCreated {
			t.Fatalf("request %d: status = %d: %s", i, rec.Code, rec.Body)
		}
	}
	if !limited {
		t.Fatal("never got rate limited across 20 sign-ups")
	}
}
