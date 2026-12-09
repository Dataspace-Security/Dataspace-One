package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func waitMail(t *testing.T, f *fixture, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f.mailer.count() >= n {
			return
		}
	}
	t.Fatalf("mailer sent %d messages, want %d", f.mailer.count(), n)
}

// Sign-in without naming a workspace, for an address whose domain is not
// verified to one: the code goes to the person's own workspace and is
// checked without a workspace name; the page's answer is the same for an
// address with no account, so it cannot be used to probe.
func TestEmailFirstSignInOpensThePersonsOwnWorkspace(t *testing.T) {
	f := newFixture(t)
	addr := "priya-" + uuid.NewString()[:8] + "@alpha.example"
	if _, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantA.ID, Email: addr, Role: "analyst"}); err != nil {
		t.Fatal(err)
	}
	nobody := "nobody-" + uuid.NewString()[:8] + "@alpha.example"

	known := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{"email": strings.ToUpper(addr[:1]) + addr[1:]})
	unknown := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{"email": nobody})
	if known.Code != http.StatusOK || unknown.Code != http.StatusOK || known.Body.String() != unknown.Body.String() {
		t.Fatalf("answers differ: %d %q / %d %q", known.Code, known.Body, unknown.Code, unknown.Body)
	}
	waitMail(t, f, 1)
	time.Sleep(200 * time.Millisecond)
	if f.mailer.count() != 1 {
		t.Fatalf("mailer sent %d, want 1 (none for the address with no account)", f.mailer.count())
	}
	sent, _ := f.mailer.last()
	if sent.To != addr {
		t.Fatalf("sent to %q", sent.To)
	}
	code := extractCode(t, sent.Body)

	if rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{"email": addr, "code": "000000"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", rec.Code)
	}
	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{"email": addr, "code": code})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	if findCookie(rec.Result().Cookies(), api.SessionCookie) == nil {
		t.Fatal("no session")
	}
	if body := decode(t, rec.Body); body["email"] != addr {
		t.Fatalf("signed in as %v", body["email"])
	}
	// No pending code: looks like a wrong code.
	if rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{"email": nobody, "code": code}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no pending code: %d", rec.Code)
	}
}

// An address in two workspaces gets a link to each, by email, and no code.
func TestEmailFirstSignInListsSeveralWorkspacesByEmail(t *testing.T) {
	f := newFixture(t)
	addr := "both-" + uuid.NewString()[:8] + "@alpha.example"
	for _, tenant := range []store.Tenant{f.tenantA, f.tenantB} {
		if _, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: tenant.ID, Email: addr, Role: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{"email": addr})
	waitMail(t, f, 1)
	sent, _ := f.mailer.last()
	if !strings.Contains(sent.Subject, "Choose your DSS ONE workspace") ||
		!strings.Contains(sent.Body, "org="+f.tenantA.Slug) || !strings.Contains(sent.Body, "org="+f.tenantB.Slug) {
		t.Fatalf("mail %q:\n%s", sent.Subject, sent.Body)
	}
}
