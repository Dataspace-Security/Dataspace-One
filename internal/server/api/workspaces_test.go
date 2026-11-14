package api_test

import (
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Workspaces are resolved by email across tenants, and every number on a
// row is computed inside the tenant it belongs to. These tests seed the
// same address into both fixture tenants and check that the list says
// both, that the counts are each tenant's own, and that a switch issues a
// session in the other tenant while ending the one it came from.

type workspaceRow struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Region string `json:"region"`
	Plan   string `json:"plan"`
	Role   string `json:"role"`
	Seats  struct {
		Used int  `json:"used"`
		Max  *int `json:"max"`
	} `json:"seats"`
	Reporting        int    `json:"reporting"`
	OpenIncidents    int    `json:"open_incidents"`
	OverdueIncidents int    `json:"overdue_incidents"`
	Enforcement      string `json:"enforcement"`
	Current          bool   `json:"current"`
}

// listWorkspaces returns the rows for the fixture's own two tenants, keyed
// by slug. Every fixture in this package seeds admin@alpha.example into
// tenants of its own in the one shared test database, and membership is by
// email across tenants, so the full answer legitimately includes other
// tests' tenants; only this fixture's are asserted on.
func (f *fixture) listWorkspaces(t *testing.T, token string) map[string]workspaceRow {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/workspaces", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list workspaces: status %d, body %s", rec.Code, rec.Body)
	}
	var body struct {
		Workspaces []workspaceRow `json:"workspaces"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	mine := map[string]workspaceRow{}
	for _, row := range body.Workspaces {
		if row.Slug == f.tenantA.Slug || row.Slug == f.tenantB.Slug {
			mine[row.Slug] = row
		}
	}
	return mine
}

// addToTenantB gives the fixture's tenant-A admin a second account, in
// tenant B, under a differently-cased spelling of the same address: the
// match is by email, and email is not case-sensitive.
func (f *fixture) addToTenantB(t *testing.T, role string) store.User {
	t.Helper()
	u, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantB.ID, Email: "Admin@Alpha.example", Role: role,
	})
	if err != nil {
		t.Fatalf("create user in tenant B: %v", err)
	}
	return u
}

func TestWorkspacesListsEveryTenantTheEmailBelongsTo(t *testing.T) {
	f := newFixture(t)
	f.verifyEmail(t, "admin@alpha.example")
	f.addToTenantB(t, "auditor")

	rows := f.listWorkspaces(t, "token-a")
	a, ok := rows[f.tenantA.Slug]
	if !ok {
		t.Fatalf("tenant A is missing from %+v", rows)
	}
	b, ok := rows[f.tenantB.Slug]
	if !ok {
		t.Fatalf("tenant B is missing from %+v", rows)
	}

	if !a.Current || b.Current {
		t.Errorf("current: A = %v, B = %v; want only the session's own tenant", a.Current, b.Current)
	}
	if a.Role != "admin" || b.Role != "auditor" {
		t.Errorf("roles: A = %q, B = %q; want the role held in each tenant", a.Role, b.Role)
	}
	if a.Region != "ap-south-1" || a.Plan != "trial" {
		t.Errorf("region/plan = %q/%q, want the column defaults", a.Region, a.Plan)
	}
	if a.Seats.Max != nil {
		t.Errorf("seats.max = %d on an unlicensed deployment, want null", *a.Seats.Max)
	}
	if a.Name != f.tenantA.Name || a.ID != f.tenantA.ID.String() {
		t.Errorf("row names %q/%q, want %q/%q", a.Name, a.ID, f.tenantA.Name, f.tenantA.ID)
	}
}

func TestWorkspacesOmitsDisabledAndServiceAccounts(t *testing.T) {
	f := newFixture(t)
	f.verifyEmail(t, "admin@alpha.example")
	ctx := context.Background()

	disabled := f.addToTenantB(t, "admin")
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update users set disabled = true where tenant_id = $1 and id = $2`,
		f.tenantB.ID, disabled.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}

	rows := f.listWorkspaces(t, "token-a")
	if _, ok := rows[f.tenantA.Slug]; !ok {
		t.Fatalf("tenant A is missing from %+v", rows)
	}
	if _, ok := rows[f.tenantB.Slug]; ok {
		t.Fatalf("a disabled account must not count as a workspace: %+v", rows)
	}

	// Every role sees its own list: an auditor is not an administrator here
	// and still has workspaces.
	if rec := f.do(t, http.MethodGet, "/api/v1/workspaces", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor: status %d, want 200", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/workspaces", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: status %d, want 401", rec.Code)
	}
}

// TestWorkspaceCountsAreEachTenantsOwn seeds incidents and a heartbeat in
// tenant B only and checks that they show on B's row and nowhere else --
// the row for A, computed under A's RLS, cannot see them.
func TestWorkspaceCountsAreEachTenantsOwn(t *testing.T) {
	f := newFixture(t)
	f.verifyEmail(t, "admin@alpha.example")
	ctx := context.Background()
	f.addToTenantB(t, "admin")

	seedIncident(t, f, f.tenantB, nil)
	seedOverdueIncident(t, f, f.tenantB)

	devices, err := f.env.DB.ListDevices(ctx, f.tenantB.ID)
	if err != nil || len(devices) != 1 {
		t.Fatalf("list B's devices: %v (%d)", err, len(devices))
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantB.ID, devices[0].ID, time.Now(), 0, store.DeviceHealth{}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	rows := f.listWorkspaces(t, "token-a")
	a, b := rows[f.tenantA.Slug], rows[f.tenantB.Slug]

	if b.OpenIncidents != 2 || b.OverdueIncidents != 1 {
		t.Errorf("B: open = %d, overdue = %d; want 2 and 1", b.OpenIncidents, b.OverdueIncidents)
	}
	if b.Seats.Used != 1 || b.Reporting != 1 {
		t.Errorf("B: seats.used = %d, reporting = %d; want 1 and 1", b.Seats.Used, b.Reporting)
	}
	if b.Enforcement != "monitor" {
		t.Errorf("B: enforcement = %q, want monitor (one live device in monitor mode)", b.Enforcement)
	}

	if a.OpenIncidents != 0 || a.OverdueIncidents != 0 {
		t.Errorf("A: open = %d, overdue = %d; want 0 and 0 -- B's incidents leaked into A's row",
			a.OpenIncidents, a.OverdueIncidents)
	}
	if a.Seats.Used != 1 || a.Reporting != 0 {
		t.Errorf("A: seats.used = %d, reporting = %d; want 1 and 0 (never heartbeated)",
			a.Seats.Used, a.Reporting)
	}
}

func TestSwitchWorkspaceIssuesASessionInTheOtherTenant(t *testing.T) {
	f := newFixture(t)
	f.verifyEmail(t, "admin@alpha.example")
	userB := f.addToTenantB(t, "analyst")
	cookie := f.signIn(t, "token-a")

	rec := f.withCookie(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", cookie, "same-origin")
	if rec.Code != http.StatusOK {
		t.Fatalf("switch: status %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["tenant_id"] != f.tenantB.ID.String() || body["user_id"] != userB.ID.String() || body["role"] != "analyst" {
		t.Errorf("switch answered %v, want tenant B's user and role", body)
	}

	var fresh *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "dlp_session" {
			fresh = c
		}
	}
	if fresh == nil || fresh.Value == "" || !fresh.HttpOnly {
		t.Fatalf("switch set no usable session cookie: %+v", fresh)
	}

	// The new cookie is a session in tenant B.
	who := f.withCookie(t, http.MethodGet, "/api/v1/session", fresh, "")
	if who.Code != http.StatusOK {
		t.Fatalf("new session: status %d", who.Code)
	}
	if got := decode(t, who.Body)["tenant_id"]; got != f.tenantB.ID.String() {
		t.Errorf("new session is in tenant %v, want %v", got, f.tenantB.ID)
	}

	// The old one is finished.
	if old := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, ""); old.Code != http.StatusUnauthorized {
		t.Errorf("the session switched away from still authenticates: status %d", old.Code)
	}

	// Audited where it happened, on both sides.
	if n := f.countAudit(t, "session.switch"); n != 1 {
		t.Errorf("tenant A has %d session.switch rows, want 1 (the departure)", n)
	}
	leave := f.lastAuditDetail(t, "session.switch")
	if leave["direction"] != "leave" || leave["to"] != f.tenantB.Slug {
		t.Errorf("departure detail = %v", leave)
	}
	var arrivals int
	var arriveRaw string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select count(*), max(detail) from audit_log
		where tenant_id = $1 and action = 'session.switch'`, f.tenantB.ID,
	).Scan(&arrivals, &arriveRaw); err != nil {
		t.Fatalf("read B's audit: %v", err)
	}
	if arrivals != 1 {
		t.Errorf("tenant B has %d session.switch rows, want 1 (the arrival)", arrivals)
	}
	var arrive map[string]any
	if err := json.Unmarshal([]byte(arriveRaw), &arrive); err != nil {
		t.Fatalf("decode arrival detail %q: %v", arriveRaw, err)
	}
	if arrive["direction"] != "arrive" || arrive["from"] != f.tenantA.Slug {
		t.Errorf("arrival detail = %v", arrive)
	}
}

func TestSwitchWorkspaceRefusesANonMember(t *testing.T) {
	f := newFixture(t)
	f.verifyEmail(t, "admin@alpha.example")
	cookie := f.signIn(t, "token-a")

	// admin@alpha.example exists only in tenant A.
	rec := f.withCookie(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", cookie, "same-origin")
	if rec.Code != http.StatusNotFound {
		t.Errorf("switch to a tenant one does not belong to: status %d, want 404", rec.Code)
	}
	// A slug that does not exist reads identically.
	rec = f.withCookie(t, http.MethodPost, "/api/v1/workspaces/no-such-tenant/switch", cookie, "same-origin")
	if rec.Code != http.StatusNotFound {
		t.Errorf("switch to an unknown slug: status %d, want 404", rec.Code)
	}

	// Nothing changed: the session still works, nothing was audited.
	if still := f.withCookie(t, http.MethodGet, "/api/v1/session", cookie, ""); still.Code != http.StatusOK {
		t.Errorf("a refused switch ended the session: status %d", still.Code)
	}
	if n := f.countAudit(t, "session.switch"); n != 0 {
		t.Errorf("a refused switch wrote %d audit rows", n)
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous switch: status %d, want 401", rec.Code)
	}
}

// verifyEmail marks the fixture's tenant-A admin as having proven their
// mailbox, the way one email-code sign-in does. The fixture signs in with
// development tokens, which prove nothing about an address.
func (f *fixture) verifyEmail(t *testing.T, email string) {
	t.Helper()
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`update users set email_verified_at = now() where tenant_id = $1 and lower(email) = lower($2)`,
		f.tenantA.ID, email); err != nil {
		t.Fatalf("verify email: %v", err)
	}
}

func TestWorkspacesNeedAVerifiedPerson(t *testing.T) {
	f := newFixture(t)
	f.addToTenantB(t, "owner")

	// Unverified: the list is this workspace alone and a switch is refused,
	// however many tenants carry the same address. This is the whole point
	// of the check -- a tenant admin can create a users row with any email.
	rec := f.do(t, http.MethodGet, "/api/v1/workspaces", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: status %d", rec.Code)
	}
	body := decode(t, rec.Body)
	if body["identity_verified"] != false {
		t.Errorf("identity_verified = %v, want false before any email-code sign-in", body["identity_verified"])
	}
	rows := f.listWorkspaces(t, "token-a")
	if _, leaked := rows[f.tenantB.Slug]; leaked {
		t.Errorf("an unverified caller was shown tenant B: %+v", rows)
	}
	if _, ok := rows[f.tenantA.Slug]; !ok {
		t.Errorf("the caller's own workspace is missing: %+v", rows)
	}
	cookie := f.signIn(t, "token-a")
	rec = f.withCookie(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", cookie, "same-origin")
	if rec.Code != http.StatusForbidden {
		t.Errorf("unverified switch: status %d, want 403", rec.Code)
	}
	if n := f.countAudit(t, "session.switch"); n != 0 {
		t.Errorf("a refused switch wrote %d audit rows", n)
	}

	// A service account named after a victim is never a person, verified or
	// not: it must not list or switch even once its row is flagged.
	_, saToken := f.createServiceAccount(t, "Admin@Alpha.example", "admin")
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`update users set email_verified_at = now() where tenant_id = $1 and is_service_account`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	rows = f.listWorkspaces(t, saToken)
	if _, leaked := rows[f.tenantB.Slug]; leaked {
		t.Errorf("a service account was shown tenant B: %+v", rows)
	}
	rec = f.do(t, http.MethodPost, "/api/v1/workspaces/"+f.tenantB.Slug+"/switch", saToken)
	if rec.Code != http.StatusForbidden {
		t.Errorf("service-account switch: status %d, want 403; body %s", rec.Code, rec.Body)
	}

	// Verified: the same person now sees and reaches tenant B.
	f.verifyEmail(t, "admin@alpha.example")
	rows = f.listWorkspaces(t, "token-a")
	if _, ok := rows[f.tenantB.Slug]; !ok {
		t.Errorf("a verified caller does not see tenant B: %+v", rows)
	}
}

func TestEmailCodeSignInVerifiesTheAddress(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	user, err := f.env.DB.FindUser(ctx, f.tenantA.Slug, "admin@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.env.DB.EmailVerified(ctx, f.tenantA.ID, user.ID); ok {
		t.Fatal("fixture user is verified before any sign-in")
	}
	if err := f.env.DB.MarkEmailVerified(ctx, f.tenantA.ID, user.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	ok, err := f.env.DB.EmailVerified(ctx, f.tenantA.ID, user.ID)
	if err != nil || !ok {
		t.Fatalf("verified = %v, %v; want true after marking", ok, err)
	}
	// Idempotent and never for a service account.
	if err := f.env.DB.MarkEmailVerified(ctx, f.tenantA.ID, user.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	id, _ := f.createServiceAccount(t, "bot@alpha.example", "analyst")
	saID := uuid.MustParse(id)
	if err := f.env.DB.MarkEmailVerified(ctx, f.tenantA.ID, saID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.env.DB.EmailVerified(ctx, f.tenantA.ID, saID); ok {
		t.Error("a service account became verified")
	}
}
