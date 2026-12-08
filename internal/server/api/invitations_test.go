package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Invitations: how a tenant without an identity provider gets its second
// member. The rows are created by an admin; the account is created by the
// invitee's first verified email code (otp.go).

// newMembersFixture is newFixture plus an owner in tenant A, reachable as
// token-a-owner. The default fixture has no owner because nothing before
// the Members page distinguished one from an admin; the owner-only rules
// here (granting owner, inviting an owner, the last-owner guard) need one.
func newMembersFixture(t *testing.T) (*fixture, store.User) {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
	})
	owner, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f, owner
}

func (f *fixture) invite(t *testing.T, token, role string, emails ...string) map[string]any {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/invitations", token, map[string]any{
		"emails": emails, "role": role,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite: status = %d, body %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func (f *fixture) openInvitations(t *testing.T, token string) []map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/invitations", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list invitations: status = %d, body %s", rec.Code, rec.Body)
	}
	raw, _ := decode(t, rec.Body)["invitations"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func TestCreateInvitationsEmailsEachInviteeAndAudits(t *testing.T) {
	f := newFixture(t)

	body := f.invite(t, "token-a", "analyst", "Priya.N@alpha.example", "arjun.m@alpha.example")
	created, _ := body["invitations"].([]any)
	if len(created) != 2 {
		t.Fatalf("created %d invitations, want 2: %v", len(created), body)
	}
	if body["mail"] != "sent" {
		t.Errorf("mail = %v, want sent", body["mail"])
	}
	if f.mailer.count() != 2 {
		t.Fatalf("mailer sent %d messages, want 2", f.mailer.count())
	}
	sent, _ := f.mailer.last()
	if sent.To != "arjun.m@alpha.example" {
		t.Errorf("last mail to %q, want arjun.m@alpha.example", sent.To)
	}
	if !strings.Contains(sent.Subject, "You're invited to "+f.tenantA.Name+" on DSS ONE") {
		t.Errorf("subject = %q, want the tenant name in it", sent.Subject)
	}
	for _, want := range []string{"admin@alpha.example", "an analyst", "7 days", "email", "http://example.com/"} {
		if !strings.Contains(sent.Body, want) {
			t.Errorf("invitation body lacks %q:\n%s", want, sent.Body)
		}
	}

	if n := f.countAudit(t, "invitation.create"); n != 2 {
		t.Errorf("invitation.create audit rows = %d, want 2", n)
	}
	detail := f.lastAuditDetail(t, "invitation.create")
	if detail["email"] != "arjun.m@alpha.example" || detail["role"] != "analyst" {
		t.Errorf("audit detail = %v", detail)
	}

	open := f.openInvitations(t, "token-a")
	if len(open) != 2 {
		t.Fatalf("open invitations = %d, want 2", len(open))
	}
	// Addresses are stored lower-cased: the sign-in path compares them that
	// way, and "Priya.N@" and "priya.n@" are one mailbox.
	var emails []string
	for _, inv := range open {
		emails = append(emails, inv["email"].(string))
		if inv["invited_by_email"] != "admin@alpha.example" {
			t.Errorf("invited_by_email = %v, want admin@alpha.example", inv["invited_by_email"])
		}
		if inv["expired"] != false {
			t.Errorf("fresh invitation reads expired: %v", inv)
		}
	}
	// Both were created in one request, so their order is not part of the
	// contract.
	sort.Strings(emails)
	if strings.Join(emails, ",") != "arjun.m@alpha.example,priya.n@alpha.example" {
		t.Errorf("open invitations = %v", emails)
	}
}

func TestCreateInvitationsSkipsAddressesThatAlreadyHaveAnAccount(t *testing.T) {
	f := newFixture(t)

	body := f.invite(t, "token-a", "analyst", "admin@alpha.example", "new@alpha.example")
	skipped, _ := body["skipped"].([]any)
	if len(skipped) != 1 || skipped[0] != "admin@alpha.example" {
		t.Errorf("skipped = %v, want [admin@alpha.example]", skipped)
	}
	created, _ := body["invitations"].([]any)
	if len(created) != 1 {
		t.Errorf("created = %d, want 1", len(created))
	}
	if f.mailer.count() != 1 {
		t.Errorf("mailer sent %d, want 1 -- an existing user must not get an invitation", f.mailer.count())
	}
}

func TestInvitingTheSameAddressTwiceKeepsOneOpenInvitation(t *testing.T) {
	f, _ := newMembersFixture(t)

	first := f.invite(t, "token-a", "analyst", "twice@alpha.example")
	second := f.invite(t, "token-a-owner", "auditor", "twice@alpha.example")

	open := f.openInvitations(t, "token-a")
	if len(open) != 1 {
		t.Fatalf("open invitations = %d, want 1 -- the second invite refreshes the first", len(open))
	}
	firstID := first["invitations"].([]any)[0].(map[string]any)["id"]
	secondID := second["invitations"].([]any)[0].(map[string]any)["id"]
	if firstID != secondID {
		t.Errorf("refresh changed the id: %v -> %v", firstID, secondID)
	}
	if open[0]["role"] != "auditor" || open[0]["invited_by_email"] != "owner@alpha.example" {
		t.Errorf("refreshed invitation = %v, want the second invite's role and inviter", open[0])
	}
}

func TestOnlyAnOwnerCanInviteAnOwner(t *testing.T) {
	f, _ := newMembersFixture(t)

	rec := f.postJSON(t, "/api/v1/invitations", "token-a", map[string]any{
		"emails": []string{"co-owner@alpha.example"}, "role": "owner",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("admin inviting an owner = %d, want 403", rec.Code)
	}
	if f.mailer.count() != 0 {
		t.Error("a refused invitation was emailed")
	}
	f.invite(t, "token-a-owner", "owner", "co-owner@alpha.example")
}

// The owner rule follows the invitation: an admin who may not invite an
// owner may not give an owner's invitation another seven days, nor withdraw
// the one an owner sent.
func TestOnlyAnOwnerCanResendOrRevokeAnOwnerInvitation(t *testing.T) {
	f, _ := newMembersFixture(t)
	body := f.invite(t, "token-a-owner", "owner", "co-owner@alpha.example")
	id := body["invitations"].([]any)[0].(map[string]any)["id"].(string)
	sent := f.mailer.count()

	rec := f.postJSON(t, "/api/v1/invitations/"+id+"/resend", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Errorf("admin resending an owner invitation = %d, want 403 (body %s)", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-a")
	if rec.Code != http.StatusForbidden {
		t.Errorf("admin revoking an owner invitation = %d, want 403 (body %s)", rec.Code, rec.Body)
	}
	if f.mailer.count() != sent {
		t.Error("a refused resend was emailed")
	}
	if f.countAudit(t, "invitation.resend")+f.countAudit(t, "invitation.revoke") != 0 {
		t.Error("a refused resend or revoke was audited")
	}
	if open := f.openInvitations(t, "token-a-owner"); len(open) != 1 || open[0]["id"] != id {
		t.Errorf("open invitations after the refusals = %v, want the owner invitation still open", open)
	}

	// The owner may do both.
	rec = f.postJSON(t, "/api/v1/invitations/"+id+"/resend", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Errorf("owner resend = %d (body %s)", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-a-owner")
	if rec.Code != http.StatusOK {
		t.Errorf("owner revoke = %d (body %s)", rec.Code, rec.Body)
	}

	// An admin still manages every other invitation.
	body = f.invite(t, "token-a", "analyst", "analyst2@alpha.example")
	id = body["invitations"].([]any)[0].(map[string]any)["id"].(string)
	if rec := f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-a"); rec.Code != http.StatusOK {
		t.Errorf("admin revoking an analyst invitation = %d, want 200", rec.Code)
	}
}

func TestCreateInvitationsValidation(t *testing.T) {
	f := newFixture(t)

	for name, body := range map[string]map[string]any{
		"unknown role":  {"emails": []string{"x@alpha.example"}, "role": "superuser"},
		"no emails":     {"emails": []string{}, "role": "analyst"},
		"invalid email": {"emails": []string{"not an address"}, "role": "analyst"},
	} {
		rec := f.postJSON(t, "/api/v1/invitations", "token-a", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestInvitationsRequireAnAdministrator(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"emails": []string{"x@alpha.example"}, "role": "analyst"}

	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.postJSON(t, "/api/v1/invitations", token, body); rec.Code != http.StatusForbidden {
			t.Errorf("%s POST = %d, want 403", token, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, "/api/v1/invitations", token); rec.Code != http.StatusForbidden {
			t.Errorf("%s GET = %d, want 403", token, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/invitations", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET = %d, want 401", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/invitations", "", body); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated POST = %d, want 401", rec.Code)
	}
}

// TestCreateInvitationsWithoutAMailerStillCreatesRows: the rows are the
// invitation; the email is a courtesy. A deployment with no relay gets
// told so and the administrator passes the sign-in instructions on by hand.
func TestCreateInvitationsWithoutAMailerStillCreatesRows(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Mailer = nil
		o.Log = slog.New(slog.DiscardHandler)
	})

	body := f.invite(t, "token-a", "analyst", "nomail@alpha.example")
	if body["mail"] != "not configured" {
		t.Errorf("mail = %v, want \"not configured\"", body["mail"])
	}
	if len(f.openInvitations(t, "token-a")) != 1 {
		t.Error("the invitation row was not created without a mailer")
	}
	if f.countAudit(t, "invitation.create") != 1 {
		t.Error("no audit row without a mailer")
	}
}

func TestInvitedAddressSignsInWithAnEmailCodeAndBecomesAMember(t *testing.T) {
	f := newFixture(t)
	f.invite(t, "token-a", "auditor", "newcomer@alpha.example")

	rec := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "Newcomer@alpha.example",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("request code: %d %s", rec.Code, rec.Body)
	}
	sent, _ := f.mailer.last()
	if sent.To != "newcomer@alpha.example" || !strings.Contains(sent.Subject, "sign-in code") {
		t.Fatalf("no code was mailed to the invitee: %+v", sent)
	}
	code := extractCode(t, sent.Body)

	rec = f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "newcomer@alpha.example", "code": code,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	session := decode(t, rec.Body)
	if session["email"] != "newcomer@alpha.example" || session["role"] != "auditor" {
		t.Errorf("session = %v, want the invitee at the invited role", session)
	}
	if findCookie(rec.Result().Cookies(), api.SessionCookie) == nil {
		t.Error("no session cookie for the new member")
	}

	// The account now exists, at the invitation's role, with no display
	// name, and the invitation is closed.
	rec = f.do(t, http.MethodGet, "/api/v1/users", "token-a")
	users, _ := decode(t, rec.Body)["users"].([]any)
	found := false
	for _, u := range users {
		row := u.(map[string]any)
		if row["email"] == "newcomer@alpha.example" {
			found = true
			if row["role"] != "auditor" || row["disabled"] != false {
				t.Errorf("new member row = %v", row)
			}
			if _, has := row["display_name"]; has {
				t.Errorf("new member has a display name: %v", row)
			}
		}
	}
	if !found {
		t.Error("the invitee is not in the user list after accepting")
	}
	if len(f.openInvitations(t, "token-a")) != 0 {
		t.Error("the invitation is still open after acceptance")
	}
	if f.countAudit(t, "invitation.accept") != 1 {
		t.Error("no invitation.accept audit row")
	}
	detail := f.lastAuditDetail(t, "invitation.accept")
	if detail["email"] != "newcomer@alpha.example" || detail["role"] != "auditor" {
		t.Errorf("accept audit detail = %v", detail)
	}

	// The same code cannot create a second account or sign in again.
	rec = f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "newcomer@alpha.example", "code": code,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("reused invitation code = %d, want 401", rec.Code)
	}
}

// TestInvitationCodeRequestLooksLikeAnyOther: inviting an address must not
// make the request endpoint say anything different about it than about an
// unknown address or an existing user's -- the no-enumeration rule the
// endpoint already had.
func TestInvitationCodeRequestLooksLikeAnyOther(t *testing.T) {
	f := newFixture(t)
	f.invite(t, "token-a", "analyst", "invited@alpha.example")

	invited := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "invited@alpha.example",
	})
	unknown := f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "stranger@alpha.example",
	})
	if invited.Code != unknown.Code || invited.Body.String() != unknown.Body.String() {
		t.Errorf("invited (%d %s) and unknown (%d %s) differ",
			invited.Code, invited.Body, unknown.Code, unknown.Body)
	}

	wrong := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "invited@alpha.example", "code": "000000",
	})
	stranger := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "stranger@alpha.example", "code": "000000",
	})
	// Bodies carry a per-request id, so compare the message, not the bytes.
	if wrong.Code != http.StatusUnauthorized || decode(t, wrong.Body)["error"] != decode(t, stranger.Body)["error"] {
		t.Errorf("a wrong code for an invitee (%d) reads differently from a stranger's (%d)",
			wrong.Code, stranger.Code)
	}
}

func TestRevokedInvitationCannotBeUsedToSignIn(t *testing.T) {
	f := newFixture(t)
	body := f.invite(t, "token-a", "analyst", "revoked@alpha.example")
	id := body["invitations"].([]any)[0].(map[string]any)["id"].(string)

	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantA.Slug, "email": "revoked@alpha.example",
	})
	sent, _ := f.mailer.last()
	code := extractCode(t, sent.Body)

	if rec := f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "invitation.revoke") != 1 {
		t.Error("no invitation.revoke audit row")
	}
	if len(f.openInvitations(t, "token-a")) != 0 {
		t.Error("revoked invitation still listed as open")
	}

	rec := f.otpPost(t, "/api/v1/auth/otp/verify", map[string]any{
		"tenant": f.tenantA.Slug, "email": "revoked@alpha.example", "code": code,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("verify after revoke = %d, want 401", rec.Code)
	}
	// Revoking twice: the second is a conflict, not a success.
	if rec := f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-a"); rec.Code != http.StatusConflict {
		t.Errorf("second revoke = %d, want 409", rec.Code)
	}
}

func TestResendInvitationEmailsAgainAndExtendsExpiry(t *testing.T) {
	f := newFixture(t)
	body := f.invite(t, "token-a", "analyst", "resend@alpha.example")
	inv := body["invitations"].([]any)[0].(map[string]any)
	id := inv["id"].(string)
	firstExpiry := inv["expires_at"].(string)

	rec := f.postJSON(t, "/api/v1/invitations/"+id+"/resend", "token-a", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("resend: %d %s", rec.Code, rec.Body)
	}
	resent := decode(t, rec.Body)["invitation"].(map[string]any)
	if resent["expires_at"].(string) < firstExpiry {
		t.Errorf("resend did not extend expiry: %s -> %s", firstExpiry, resent["expires_at"])
	}
	if f.mailer.count() != 2 {
		t.Errorf("mailer sent %d, want 2", f.mailer.count())
	}
	if f.countAudit(t, "invitation.resend") != 1 {
		t.Error("no invitation.resend audit row")
	}
}

func TestInvitationsAreTenantScoped(t *testing.T) {
	f := newFixture(t)
	body := f.invite(t, "token-a", "analyst", "scoped@alpha.example")
	id := body["invitations"].([]any)[0].(map[string]any)["id"].(string)

	if got := f.openInvitations(t, "token-b"); len(got) != 0 {
		t.Errorf("tenant B sees %d of tenant A's invitations", len(got))
	}
	if rec := f.postJSON(t, "/api/v1/invitations/"+id+"/resend", "token-b", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant resend = %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/invitations/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke = %d, want 404", rec.Code)
	}
	// And the invitation is to alpha-bank: a code requested against
	// beta-nbfc's slug for the same address goes nowhere.
	before := f.mailer.count()
	f.otpPost(t, "/api/v1/auth/otp/request", map[string]any{
		"tenant": f.tenantB.Slug, "email": "scoped@alpha.example",
	})
	if f.mailer.count() != before {
		t.Error("a code was issued for an invitation in another tenant")
	}
}

// The sign-in page asks for the organisation before anything else, and an
// invitation that only names the tenant's display name ("Alpha Bank") leaves
// the new member stuck at the first field: what they must type is the slug.
// The mail says it, and links to a sign-in page with it already filled in.
func TestTheInvitationTellsTheInviteeWhichOrganisationToEnter(t *testing.T) {
	f := newFixture(t)
	f.invite(t, "token-a", "analyst", "new.hire@alpha.example")
	sent, _ := f.mailer.last()
	slug := f.tenantA.Slug
	for _, want := range []string{"Organisation: " + slug, "/?org=" + slug} {
		if !strings.Contains(sent.Body, want) {
			t.Errorf("invitation body lacks %q:\n%s", want, sent.Body)
		}
	}
}

// Anyone can sign up a workspace and invite any address. Were the link built
// from the request's Host header, a forged Host would make our mail server
// send a sign-in link to someone else's site. With the console's address
// configured, the header is ignored.
func TestAnInvitationLinksToTheConfiguredConsoleNotTheRequestHost(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.ConsoleURL = "https://dlp.bank.example/" })

	raw, _ := json.Marshal(map[string]any{"emails": []string{"priya@alpha.example"}, "role": "analyst"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations", bytes.NewReader(raw))
	req.Host = "dlp-login.evil.example"
	req.Header.Set("Authorization", "Bearer token-a")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite = %d %s", rec.Code, rec.Body)
	}

	sent, _ := f.mailer.last()
	if strings.Contains(sent.Body, "evil.example") {
		t.Fatalf("the invitation links to the forged host:\n%s", sent.Body)
	}
	if !strings.Contains(sent.Body, "https://dlp.bank.example/?org="+f.tenantA.Slug) {
		t.Errorf("the invitation does not link to the configured console:\n%s", sent.Body)
	}
}
