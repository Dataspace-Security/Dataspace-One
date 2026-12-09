package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (f *fixture) cookieReq(t *testing.T, method, target string, c *http.Cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.AddCookie(c)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// PRD 45 end to end: tenant B becomes a partner, tenant A (the customer)
// issues a link code, B redeems it, B's staff member sees A's numbers and
// enters A as a partner user -- audited in A's trail, unable to mint access
// that would outlive it -- and A revokes, which ends the session at once.
func TestPartnerLinkEnterAndRevoke(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db := f.env.DB
	var staffID uuid.UUID
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id from users where tenant_id = $1 and email = 'admin@beta.example'`,
		f.tenantB.ID).Scan(&staffID); err != nil {
		t.Fatal(err)
	}

	// Not a partner yet.
	if rec := f.do(t, http.MethodGet, "/api/v1/partner/customers", "token-b"); rec.Code != http.StatusForbidden {
		t.Fatalf("customers before partner = %d", rec.Code)
	}
	if err := db.SetPartner(ctx, f.tenantB.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/partner/staff/"+staffID.String(), "token-b",
		map[string]any{"role": "partner_admin", "all_customers": true}); rec.Code != http.StatusOK {
		t.Fatalf("staff put = %d %s", rec.Code, rec.Body)
	}

	// The customer issues a code (analyst at most); an analyst there cannot.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner-access/codes", "token-a-analyst",
		map[string]any{"max_role": "admin"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst code = %d", rec.Code)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner-access/codes", "token-a", map[string]any{"max_role": "analyst"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("code = %d %s", rec.Code, rec.Body)
	}
	code := decode(t, rec.Body)["code"].(string)

	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/links", "token-b", map[string]any{"code": code}); rec.Code != http.StatusOK {
		t.Fatalf("redeem = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/links", "token-b", map[string]any{"code": code}); rec.Code != http.StatusBadRequest {
		t.Fatalf("second redeem = %d", rec.Code)
	}

	list := f.do(t, http.MethodGet, "/api/v1/partner/customers", "token-b")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), f.tenantA.Slug) ||
		!strings.Contains(list.Body.String(), `"acts_as":"analyst"`) || !strings.Contains(list.Body.String(), `"devices"`) {
		t.Fatalf("customers = %d %s", list.Code, list.Body)
	}

	// Entering needs a person's session with a second factor.
	if rec := f.do(t, http.MethodPost, "/api/v1/partner/customers/"+f.tenantA.ID.String()+"/enter", "token-b"); rec.Code != http.StatusForbidden {
		t.Fatalf("enter with an API token = %d", rec.Code)
	}
	_, plain, err := db.CreateSessionWith(ctx, f.tenantB.ID, staffID, "test", "127.0.0.1", time.Now(),
		store.SessionOptions{AuthMethod: store.AuthMethodOTP})
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.cookieReq(t, http.MethodPost, "/api/v1/partner/customers/"+f.tenantA.ID.String()+"/enter",
		&http.Cookie{Name: api.SessionCookie, Value: plain}, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("enter without MFA = %d %s", rec.Code, rec.Body)
	}
	_, plain, _ = db.CreateSessionWith(ctx, f.tenantB.ID, staffID, "test", "127.0.0.1", time.Now(),
		store.SessionOptions{AuthMethod: store.AuthMethodOTP, MFAMethod: store.MFAMethodTOTP})
	enter := f.cookieReq(t, http.MethodPost, "/api/v1/partner/customers/"+f.tenantA.ID.String()+"/enter",
		&http.Cookie{Name: api.SessionCookie, Value: plain}, "")
	if enter.Code != http.StatusOK {
		t.Fatalf("enter = %d %s", enter.Code, enter.Body)
	}
	inA := sessionCookieOf(enter)
	if got := decode(t, enter.Body); got["role"] != "analyst" || got["tenant_id"] != f.tenantA.ID.String() ||
		!strings.HasSuffix(got["email"].(string), ".partner.invalid") {
		t.Fatalf("entered as %v", got)
	}

	// Inside A: reads work; acts that would outlive the partner are refused;
	// the customer's control over partners is not the partner's.
	if rec := f.cookieReq(t, http.MethodGet, "/api/v1/devices", inA, ""); rec.Code != http.StatusOK {
		t.Fatalf("partner read devices = %d %s", rec.Code, rec.Body)
	}
	if rec := f.cookieReq(t, http.MethodGet, "/api/v1/session", inA, ""); !strings.Contains(rec.Body.String(), `"partner":true`) {
		t.Fatalf("the partner session does not say so: %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/users", "token-a"); !strings.Contains(rec.Body.String(), `"partner":true`) ||
		!strings.Contains(rec.Body.String(), `"auth":"partner"`) {
		t.Fatalf("the member list does not mark the partner user: %s", rec.Body)
	}
	if rec := f.cookieReq(t, http.MethodPost, "/api/v1/invitations", inA, `{"emails":["x@alpha.example"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("partner invitation = %d", rec.Code)
	}
	if rec := f.cookieReq(t, http.MethodPost, "/api/v1/api-keys", inA, `{"name":"k"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("partner api key = %d", rec.Code)
	}

	var entered int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'partner.entered' and detail::jsonb->>'staff_email' = 'admin@beta.example'`,
		f.tenantA.ID).Scan(&entered); err != nil || entered != 1 {
		t.Fatalf("customer's audit of the entry = %d %v", entered, err)
	}

	// The customer revokes: the partner's session in A ends on its next request.
	partners := f.do(t, http.MethodGet, "/api/v1/partner-access", "token-a")
	if partners.Code != http.StatusOK || !strings.Contains(partners.Body.String(), f.tenantB.ID.String()) {
		t.Fatalf("partner-access = %d %s", partners.Code, partners.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/partner-access/"+f.tenantB.ID.String(), "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.cookieReq(t, http.MethodGet, "/api/v1/devices", inA, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after revocation the partner session = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/partner/customers", "token-b"); strings.Contains(rec.Body.String(), f.tenantA.Slug) {
		t.Fatal("a revoked customer is still listed")
	}
}

func TestPartnerRoleIsCappedAndScoped(t *testing.T) {
	cases := []struct{ staff, max, want string }{
		{store.PartnerAdmin, "admin", "admin"},
		{store.PartnerAdmin, "auditor", "auditor"},
		{store.PartnerAnalyst, "admin", "analyst"},
		{store.PartnerReadOnly, "admin", "auditor"},
		{"owner", "admin", ""},
	}
	for _, c := range cases {
		if got := store.PartnerCustomerRole(c.staff, c.max); got != c.want {
			t.Errorf("%s capped by %s = %q, want %q", c.staff, c.max, got, c.want)
		}
	}
}

// The partner side narrowing a staff member's reach ends their customer
// session too; a provisioned customer is linked at once.
func TestPartnerScopeNarrowingAndProvisioning(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db := f.env.DB
	var staffID uuid.UUID
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id from users where tenant_id = $1 and email = 'admin@beta.example'`,
		f.tenantB.ID).Scan(&staffID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPartner(ctx, f.tenantB.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.PutPartnerStaff(ctx, f.tenantB.ID, staffID, store.PartnerAdmin, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/customers", "token-b",
		map[string]any{"slug": "gamma-" + uuid.NewString()[:8], "name": "Gamma Ltd"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision = %d %s", rec.Code, rec.Body)
	}
	customer := uuid.MustParse(decode(t, rec.Body)["id"].(string))

	entry, err := db.EnterCustomer(ctx, f.tenantB.ID, staffID, customer)
	if err != nil || entry.Role != "admin" {
		t.Fatalf("enter provisioned customer: %+v %v", entry, err)
	}
	_, token, err := db.CreateSessionWith(ctx, customer, entry.User.ID, "test", "127.0.0.1", time.Now(),
		store.SessionOptions{MFAMethod: store.MFAMethodTOTP})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.LookupSession(ctx, token, time.Now()); err != nil {
		t.Fatalf("session before narrowing: %v", err)
	}
	// Narrowed to no customers: the session ends, and entering is refused.
	if err := db.PutPartnerStaff(ctx, f.tenantB.ID, staffID, store.PartnerAdmin, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LookupSession(ctx, token, time.Now()); err == nil {
		t.Fatal("the session outlived the staff member losing the customer")
	}
	if _, err := db.EnterCustomer(ctx, f.tenantB.ID, staffID, customer); err == nil {
		t.Fatal("entered a customer outside the staff member's reach")
	}

	// A workspace that is not a partner cannot provision.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/customers", "token-a",
		map[string]any{"slug": "x-" + uuid.NewString()[:8], "name": "X"}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-partner provision = %d", rec.Code)
	}
}
