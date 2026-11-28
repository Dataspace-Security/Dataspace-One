package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/google/uuid"
)

// The platform operator: the person who runs the deployment, signed in by an
// emailed code, driving the same /api/v1/platform/* API the shared token
// reaches. These tests pin the three things that make that safe -- only the
// configured addresses get in, a tenant's own credentials never do, and every
// act names the person who made it.

const operatorEmail = "ops@dataspace.example"

var sixDigits = regexp.MustCompile(`\b(\d{6})\b`)

func operatorFixture(t *testing.T) *fixture {
	t.Helper()
	return uncachedFixture(t, func(o *api.Options) {
		o.PlatformAdminToken = platformSecret
		o.PlatformOperators = []string{"  OPS@dataspace.example ", "second-op@dataspace.example"}
	})
}

// operatorReq is a platform request as a browser console sends it: from this
// origin, with the operator cookie when there is one.
func (f *fixture) operatorReq(t *testing.T, method, path string, body any, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func responseCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// operatorSignIn runs the whole emailed-code sign-in and returns the cookie.
func (f *fixture) operatorSignIn(t *testing.T, email string) *http.Cookie {
	t.Helper()
	before := f.mailer.count()
	rec := f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/request",
		map[string]any{"email": email}, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("request code = %d (%s)", rec.Code, rec.Body)
	}
	if f.mailer.count() != before+1 {
		t.Fatalf("no code was mailed to %s", email)
	}
	mail, _ := f.mailer.last()
	m := sixDigits.FindString(mail.Body)
	if m == "" {
		t.Fatalf("no code in the mail: %q", mail.Body)
	}
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/verify",
		map[string]any{"email": email, "code": m}, nil, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify = %d (%s)", rec.Code, rec.Body)
	}
	c := responseCookie(rec, api.OperatorCookie)
	if c == nil {
		t.Fatal("verify set no operator cookie")
	}
	return c
}

// platformAuditActors lists the actors of an action's rows about this
// fixture's workspace A, oldest first. Scoped to the workspace because the
// platform chain is deployment-wide and every test in the package shares it.
func (f *fixture) platformAuditActors(t *testing.T, action string) []string {
	t.Helper()
	rows, err := f.env.AdminConn(t).Query(t.Context(),
		`select actor from platform_audit where action = $1 and target_tenant = $2 order by seq`,
		action, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// operatorSignIns counts sign-in rows for an address; the chain is shared by
// every test, so the flow test compares before and after.
func (f *fixture) operatorSignIns(t *testing.T, email string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from platform_audit where action = 'platform.operator.sign_in' and actor = $1`,
		email).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOperatorSignInFlow(t *testing.T) {
	f := operatorFixture(t)
	signIns := f.operatorSignIns(t, operatorEmail)

	// An address that is not an operator is answered exactly as one is, and
	// nothing is mailed: the endpoint must not say who runs the deployment.
	known := f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/request", map[string]any{"email": operatorEmail}, nil, nil)
	if f.mailer.count() != 1 {
		t.Fatalf("operator got %d mails, want 1", f.mailer.count())
	}
	unknown := f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/request", map[string]any{"email": "stranger@example.com"}, nil, nil)
	if known.Code != unknown.Code || known.Body.String() != unknown.Body.String() {
		t.Errorf("operator and stranger are told apart: %d %s vs %d %s",
			known.Code, known.Body, unknown.Code, unknown.Body)
	}
	if f.mailer.count() != 1 {
		t.Errorf("a stranger was mailed a code (%d mails)", f.mailer.count())
	}

	// A wrong code does not sign in; nor does a stranger with any code.
	rec := f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/verify", map[string]any{"email": operatorEmail, "code": "000000"}, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong code = %d, want 401", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/verify", map[string]any{"email": "stranger@example.com", "code": "123456"}, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("stranger = %d, want 401", rec.Code)
	}

	// The right code signs in -- once.
	mail, _ := f.mailer.last()
	code := sixDigits.FindString(mail.Body)
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/verify", map[string]any{"email": operatorEmail, "code": code}, nil, nil)
	if rec.Code != http.StatusCreated {
		// The wrong guess above spent an attempt, not the code.
		t.Fatalf("right code = %d (%s)", rec.Code, rec.Body)
	}
	cookie := responseCookie(rec, api.OperatorCookie)
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/api/v1/platform" {
		t.Fatalf("operator cookie is not HttpOnly, Strict and path-scoped: %+v", cookie)
	}
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/verify", map[string]any{"email": operatorEmail, "code": code}, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("a code honoured twice (%d)", rec.Code)
	}

	// who am I
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/auth/me", nil, cookie, nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["email"] != operatorEmail {
		t.Errorf("me = %d %s", rec.Code, rec.Body)
	}
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/auth/me", nil, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("me without a cookie = %d, want 401", rec.Code)
	}

	// Sign-out ends the session for good.
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/logout", nil, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/auth/me", nil, cookie, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("a signed-out session still works (%d)", rec.Code)
	}
	if got := f.operatorSignIns(t, operatorEmail); got != signIns+1 {
		t.Errorf("sign-in rows went from %d to %d, want one more", signIns, got)
	}
}

func TestOperatorSignInIsOffWithoutOperatorsOrMail(t *testing.T) {
	f := uncachedFixture(t, func(o *api.Options) { o.PlatformAdminToken = platformSecret })
	rec := f.operatorReq(t, http.MethodPost, "/api/v1/platform/auth/request", map[string]any{"email": operatorEmail}, nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no operators configured = %d, want 503", rec.Code)
	}
}

func TestOperatorSessionDrivesThePlatformAPIAndIsNamedInTheAudit(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)

	rec := f.operatorReq(t, http.MethodGet, "/api/v1/platform/tenants", nil, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list tenants = %d (%s)", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	slugs := map[string]bool{}
	for _, row := range body["tenants"].([]any) {
		slugs[row.(map[string]any)["slug"].(string)] = true
	}
	if !slugs[f.tenantA.Slug] || !slugs[f.tenantB.Slug] {
		t.Errorf("tenant list is missing a workspace: %v", slugs)
	}

	// A write made as the operator is named on the chain.
	pricing := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/pricing"
	rec = f.operatorReq(t, http.MethodDelete, pricing, nil, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear pricing = %d (%s)", rec.Code, rec.Body)
	}
	if got := f.platformAuditActors(t, "platform.pricing.clear"); len(got) != 1 || got[0] != operatorEmail {
		t.Errorf("audit actors = %v, want [%s]", got, operatorEmail)
	}

	// The shared token is still a credential, and is named as the platform.
	rec = f.accountJSON(t, http.MethodDelete, pricing, "", nil,
		map[string]string{"X-Platform-Token": platformSecret})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear pricing with token = %d (%s)", rec.Code, rec.Body)
	}
	if got := f.platformAuditActors(t, "platform.pricing.clear"); len(got) != 2 || got[1] != "platform" {
		t.Errorf("token audit actors = %v", got)
	}

	// A browser on another site cannot ride the cookie.
	rec = f.operatorReq(t, http.MethodDelete, pricing, nil, cookie,
		map[string]string{"Sec-Fetch-Site": "cross-site"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site write = %d, want 403", rec.Code)
	}
}

func TestTenantCredentialsAreNotPlatformCredentials(t *testing.T) {
	f := operatorFixture(t)

	// A tenant admin's bearer token, and a real tenant session cookie, are
	// both refused by every operator route, whatever cookie name they ride.
	rec := f.accountJSON(t, http.MethodGet, "/api/v1/platform/tenants", "token-a", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant bearer = %d, want 401", rec.Code)
	}

	_, token, err := f.env.DB.CreateSession(t.Context(), f.tenantA.ID, mustUserID(t, f, "admin@alpha.example"), "test", "127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{api.OperatorCookie, "dlp_session"} {
		rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/tenants", nil,
			&http.Cookie{Name: name, Value: token}, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("tenant session as %q cookie = %d, want 401", name, rec.Code)
		}
	}
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/auth/me", nil,
		&http.Cookie{Name: api.OperatorCookie, Value: token}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant session on /auth/me = %d, want 401", rec.Code)
	}

	// And an operator's cookie is no tenant credential.
	cookie := f.operatorSignIn(t, operatorEmail)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/billing", nil)
	req.AddCookie(&http.Cookie{Name: "dlp_session", Value: cookie.Value})
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	out := httptest.NewRecorder()
	f.server.ServeHTTP(out, req)
	if out.Code != http.StatusUnauthorized {
		t.Errorf("operator cookie as a tenant session = %d, want 401", out.Code)
	}
}

func mustUserID(t *testing.T, f *fixture, email string) uuid.UUID {
	t.Helper()
	u, err := f.env.DB.FindUser(t.Context(), f.tenantA.Slug, email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestOperatorSetsNegotiatedPricesAndTheWorkspaceIsChargedThem(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	ctx := context.Background()
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "team", nil); err != nil {
		t.Fatal(err)
	}
	pricing := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/pricing"

	perSeat := func() (float64, bool) {
		rec := f.do(t, http.MethodGet, "/api/v1/billing", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("billing = %d (%s)", rec.Code, rec.Body)
		}
		totals := decode(t, rec.Body)["totals"].(map[string]any)
		return totals["per_seat_paise"].(float64), totals["negotiated"].(bool)
	}
	if per, neg := perSeat(); per != 110_00 || neg {
		t.Fatalf("list price: per seat %v negotiated %v, want 11000 / false", per, neg)
	}

	// Bad sheets are refused with a reason, and nothing is stored.
	for name, sheet := range map[string]map[string]any{
		"negative":        {"per_device": map[string]any{"monthly_paise": -1, "yearly_paise": 0}},
		"absurd":          {"per_device": map[string]any{"monthly_paise": 1 << 40, "yearly_paise": 0}},
		"unknown feature": {"features": map[string]any{"dlp/not-a-feature": 100}},
		"bad key":         {"features": map[string]any{"siem": 100}},
	} {
		rec := f.operatorReq(t, http.MethodPut, pricing, sheet, cookie, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s sheet = %d, want 400 (%s)", name, rec.Code, rec.Body)
		}
	}
	if per, neg := perSeat(); per != 110_00 || neg {
		t.Fatalf("a refused sheet changed the price: %v %v", per, neg)
	}

	rec := f.operatorReq(t, http.MethodPut, pricing, map[string]any{
		"per_device": map[string]any{"monthly_paise": 90_00, "yearly_paise": 75_00},
		"features":   map[string]any{"dlp/siem": 1234},
		"note":       "FY27 contract 4471",
	}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("set pricing = %d (%s)", rec.Code, rec.Body)
	}
	if per, neg := perSeat(); per != 90_00 || !neg {
		t.Errorf("negotiated: per seat %v negotiated %v, want 9000 / true", per, neg)
	}
	if got := f.platformAuditActors(t, "platform.pricing.set"); len(got) != 1 || got[0] != operatorEmail {
		t.Errorf("pricing audit actors = %v", got)
	}

	// The seat invoice a period renewal issues is at the negotiated price...
	inv, err := billing.IssuePeriodInvoice(ctx, f.env.DB, billing.Manual{}, f.tenantA.ID,
		"team", billing.CycleMonthly, 10, time.Now(), time.Now().AddDate(0, 1, 0), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if inv.AmountPaise != 10*90_00 {
		t.Errorf("invoice = %d paise, want %d at the negotiated price", inv.AmountPaise, 10*90_00)
	}
	// ...and the other workspace is untouched, at list price.
	inv, err = billing.IssuePeriodInvoice(ctx, f.env.DB, billing.Manual{}, f.tenantB.ID,
		"team", billing.CycleMonthly, 10, time.Now(), time.Now().AddDate(0, 1, 0), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if inv.AmountPaise != 10*110_00 {
		t.Errorf("another workspace's invoice = %d paise, want list price %d", inv.AmountPaise, 10*110_00)
	}

	// The operator sees what was agreed, and the cost report sums it.
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/tenants/"+f.tenantA.Slug, nil, cookie, nil)
	detail := decode(t, rec.Body)
	if detail["negotiated"] != true || detail["custom_prices"].(map[string]any)["note"] != "FY27 contract 4471" {
		t.Errorf("detail does not show the agreed prices: %s", rec.Body)
	}

	// A tenant's own admin cannot set its own price.
	rec = f.accountJSON(t, http.MethodPut, pricing, "token-a",
		map[string]any{"per_device": map[string]any{"monthly_paise": 1, "yearly_paise": 1}}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant admin setting its own price = %d, want 401", rec.Code)
	}

	// Clearing returns the workspace to list price.
	rec = f.operatorReq(t, http.MethodDelete, pricing, nil, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear pricing = %d (%s)", rec.Code, rec.Body)
	}
	if per, neg := perSeat(); per != 110_00 || neg {
		t.Errorf("after clearing: %v %v, want 11000 / false", per, neg)
	}
}

func TestOperatorSetsAWorkspacesPlan(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	path := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/plan"

	rec := f.operatorReq(t, http.MethodPut, path, map[string]any{"plan": "bogus", "cycle": "monthly", "seat_limit": 5}, cookie, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown plan = %d, want 400", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodPut, path, map[string]any{"plan": "team", "cycle": "weekly", "seat_limit": 5}, cookie, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown cycle = %d, want 400", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodPut, path, map[string]any{"plan": "team", "cycle": "yearly", "seat_limit": 40}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("set plan = %d (%s)", rec.Code, rec.Body)
	}
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/tenants/"+f.tenantA.Slug, nil, cookie, nil)
	d := decode(t, rec.Body)
	if d["plan"] != "team" || d["cycle"] != "yearly" || d["seat_limit"].(float64) != 40 {
		t.Errorf("plan not applied: %s", rec.Body)
	}
	if got := f.platformAuditActors(t, "platform.plan.set"); len(got) != 1 || got[0] != operatorEmail {
		t.Errorf("plan audit actors = %v", got)
	}
	rec = f.operatorReq(t, http.MethodGet, "/api/v1/platform/tenants/no-such-workspace", nil, cookie, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown workspace = %d, want 404", rec.Code)
	}
}

func TestEnteringAWorkspaceNeedsAReasonAndAPersonAndIsSeenByTheOwner(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	enter := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/enter"

	// The shared token names nobody, so it cannot enter a customer workspace.
	rec := f.accountJSON(t, http.MethodPost, enter, "", map[string]any{"reason": "investigating a ticket from the owner"},
		map[string]string{"X-Platform-Token": platformSecret})
	if rec.Code != http.StatusForbidden {
		t.Errorf("token enter = %d, want 403", rec.Code)
	}
	// A reason is required.
	rec = f.operatorReq(t, http.MethodPost, enter, map[string]any{"reason": "help"}, cookie, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("short reason = %d, want 400", rec.Code)
	}
	if got := f.platformAuditActors(t, "platform.tenant.enter"); len(got) != 0 {
		t.Fatalf("a refused entry was audited as done: %v", got)
	}

	// The owner lets support in (support_access_test.go covers the grant).
	if _, err := f.env.DB.GrantSupportAccess(t.Context(), f.tenantA.ID, uuid.Nil, 24*time.Hour,
		"ticket 4471: policy publish fails", time.Now()); err != nil {
		t.Fatal(err)
	}
	rec = f.operatorReq(t, http.MethodPost, enter,
		map[string]any{"reason": "owner reported a failed policy publish"}, cookie, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("enter = %d (%s)", rec.Code, rec.Body)
	}
	session := responseCookie(rec, "dlp_session")
	if session == nil {
		t.Fatal("entering set no workspace session")
	}
	if d := time.Until(session.Expires); d > 61*time.Minute || d < 55*time.Minute {
		t.Errorf("support session lasts %v, want about an hour", d)
	}

	// The session is the workspace's own, as its platform-support user.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(session)
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	out := httptest.NewRecorder()
	f.server.ServeHTTP(out, req)
	if out.Code != http.StatusOK {
		t.Fatalf("support session = %d (%s)", out.Code, out.Body)
	}
	who := decode(t, out.Body)
	if !strings.HasPrefix(who["email"].(string), "platform-support@") || who["role"] != "admin" {
		t.Errorf("signed in as %v", who)
	}
	if who["may_view_evidence"] == true {
		t.Error("the support user can view evidence")
	}

	// Both chains say who, why and for how long.
	if got := f.platformAuditActors(t, "platform.tenant.enter"); len(got) != 1 || got[0] != operatorEmail {
		t.Errorf("platform audit actors = %v", got)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/audit", "token-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "platform.support.enter") ||
		!strings.Contains(rec.Body.String(), operatorEmail) ||
		!strings.Contains(rec.Body.String(), "owner reported a failed policy publish") {
		t.Errorf("the workspace's own audit log does not show the entry: %s", rec.Body)
	}

	// Another workspace's data is out of reach of that session.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.AddCookie(session)
	req.Header.Set("X-Forwarded-For", "test-"+uuid.NewString())
	out = httptest.NewRecorder()
	f.server.ServeHTTP(out, req)
	if strings.Contains(out.Body.String(), f.tenantB.Slug) {
		t.Error("support session sees another workspace")
	}

	// An owner who turned support off has the last word.
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update users set disabled = true where tenant_id = $1 and email like 'platform-support@%'`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	rec = f.operatorReq(t, http.MethodPost, enter,
		map[string]any{"reason": "owner reported a failed policy publish"}, cookie, nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("entering a workspace that disabled support = %d, want 409", rec.Code)
	}
}

func TestOperatorSuspendsAndReinstatesAWorkspaceByRoute(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	base := "/api/v1/platform/tenants/" + f.tenantA.Slug

	rec := f.operatorReq(t, http.MethodPost, base+"/suspend", map[string]any{"reason": "not a reason"}, cookie, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown suspension reason = %d, want 400", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodPost, base+"/suspend", map[string]any{"reason": "non_payment"}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend = %d (%s)", rec.Code, rec.Body)
	}
	rec = f.operatorReq(t, http.MethodGet, base, nil, cookie, nil)
	if decode(t, rec.Body)["suspended"] != true {
		t.Errorf("workspace is not suspended: %s", rec.Body)
	}
	if got := f.platformAuditActors(t, "platform.account.suspend"); len(got) != 1 || got[0] != operatorEmail {
		t.Errorf("suspend audit actors = %v, want the operator", got)
	}
	rec = f.operatorReq(t, http.MethodPost, base+"/unsuspend", map[string]any{}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unsuspend = %d (%s)", rec.Code, rec.Body)
	}
	rec = f.operatorReq(t, http.MethodGet, base, nil, cookie, nil)
	if decode(t, rec.Body)["suspended"] != false {
		t.Errorf("workspace is still suspended: %s", rec.Body)
	}
	// A workspace's own admin cannot suspend anyone, themselves included.
	rec = f.accountJSON(t, http.MethodPost, base+"/suspend", "token-a", map[string]any{"reason": "non_payment"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tenant admin suspending = %d, want 401", rec.Code)
	}
}

// While a workspace is on a live trial every paid feature resolves on for it
// (billing.TrialAllowed), so the platform panel must be told, or it shows the
// stored grants and says a trial lacks features it is in fact using.
func TestPlatformTenantDetailSaysWhetherTheTrialIsLive(t *testing.T) {
	f := operatorFixture(t)
	cookie := f.operatorSignIn(t, operatorEmail)
	path := "/api/v1/platform/tenants/" + f.tenantA.Slug
	ctx := context.Background()

	live := func() bool {
		t.Helper()
		rec := f.operatorReq(t, http.MethodGet, path, nil, cookie, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get tenant = %d (%s)", rec.Code, rec.Body)
		}
		v, ok := decode(t, rec.Body)["trial_live"].(bool)
		if !ok {
			t.Fatalf("trial_live missing or not a bool: %s", rec.Body)
		}
		return v
	}

	future := time.Now().Add(7 * 24 * time.Hour)
	past := time.Now().Add(-time.Hour)
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", &future); err != nil {
		t.Fatal(err)
	}
	if !live() {
		t.Error("a trial that ends in the future is live")
	}
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", &past); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("a trial whose end has passed is not live")
	}
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", nil); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("a trial with no recorded end is not live")
	}
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "team", &future); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("a paid plan is never a live trial")
	}
}
