package api_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// fakeTXT is a DNS resolver the domain tests control: TXT records per name,
// or a not-found answer for a name it does not hold.
type fakeTXT struct {
	mu      sync.Mutex
	records map[string][]string
	asked   []string
}

func (f *fakeTXT) set(name string, recs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[name] = recs
}

func (f *fakeTXT) lookup(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, name)
	recs, ok := f.records[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return recs, nil
}

// uniqueDomain is a domain no other test verifies: verification is global
// across tenants, and the test database is shared by the package.
func uniqueDomain() string { return "alpha-" + uuid.NewString()[:8] + ".example" }

func newP3Fixture(t *testing.T) (*fixture, *fakeTXT) {
	t.Helper()
	dns := &fakeTXT{records: map[string][]string{}}
	f := newFixtureWithOptions(t, func(o *api.Options) { o.LookupTXT = dns.lookup })
	return f, dns
}

// GA10: anyone reads the request settings; only approval.configure saves
// them; the saved deciders are enforced on decide; every save is audited;
// another tenant keeps its own.
func TestRequestSettingsAreGatedAuditedAndEnforced(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/approvals/settings", "token-a-auditor")
	body := decode(t, rec.Body)
	if rec.Code != http.StatusOK || body["expiry_hours"] != float64(48) || body["can_decide"] != false {
		t.Fatalf("auditor GET = %d %v", rec.Code, body)
	}
	if body := decode(t, f.do(t, http.MethodGet, "/api/v1/approvals/settings", "token-a-analyst").Body); body["can_decide"] != true {
		t.Errorf("analyst can_decide = %v by default", body["can_decide"])
	}

	put := func(token string, hours int, roles ...string) int {
		return f.sendJSON(t, http.MethodPut, "/api/v1/approvals/settings", token,
			map[string]any{"expiry_hours": hours, "decider_roles": roles}).Code
	}
	if code := put("token-a-analyst", 24, "owner", "admin"); code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403", code)
	}
	if code := put("token-a-auditor", 24, "owner", "admin"); code != http.StatusForbidden {
		t.Errorf("auditor PUT = %d, want 403", code)
	}
	for name, c := range map[string]struct {
		hours int
		roles []string
	}{
		"no roles":     {24, nil},
		"auditor role": {24, []string{"auditor"}},
		"zero hours":   {0, []string{"admin"}},
		"too long":     {721, []string{"admin"}},
	} {
		if code := put("token-a", c.hours, c.roles...); code != http.StatusBadRequest {
			t.Errorf("%s: PUT = %d, want 400", name, code)
		}
	}
	if code := put("token-a", 24, "admin", "owner", "admin"); code != http.StatusOK {
		t.Fatalf("admin PUT = %d", code)
	}
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/approvals/settings", "token-a-analyst").Body)
	if got["expiry_hours"] != float64(24) || got["can_decide"] != false {
		t.Errorf("after save, analyst sees %v", got)
	}
	if roles := got["decider_roles"].([]any); len(roles) != 2 || roles[0] != "owner" || roles[1] != "admin" {
		t.Errorf("roles = %v, want canonical owner, admin", roles)
	}
	if rows := f.auditActions(t, f.tenantA.ID, "approval.settings"); len(rows) != 1 {
		t.Errorf("%d approval.settings audit rows, want 1", len(rows))
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/approvals/settings", "token-b").Body); other["expiry_hours"] != float64(48) {
		t.Errorf("tenant B sees %v", other["expiry_hours"])
	}

	// The analyst still holds approval.decide, but the settings take it away.
	req := f.createApproval(t, "settings-decide")
	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a-analyst",
		map[string]any{"approve": true}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst decide = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": false, "note": "no"}); rec.Code != http.StatusOK {
		t.Errorf("admin decide = %d %s", rec.Code, rec.Body)
	}
}

// GA11: "Approve once" from the console makes a single-use grant, recorded
// as such in the decision, the audit row and the device's document.
func TestApproveOnceFromTheConsole(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	policyID, _ := f.policy(t, "Customer records to personal cloud", true)
	pid := uuid.MustParse(policyID)
	filed, err := f.env.DB.CreateExceptionRequest(ctx, f.tenantA.ID, f.firstDevice(t), store.ExceptionRequest{
		DedupeKey: "exception:once", Channel: "browser_upload", ActorUser: "vikram",
		Message: "m", Reason: "Quarterly reconciliation", Duration: "1w", PolicyID: &pid,
		Destination: "drive.google.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	// A week would need step-up; once (one use within a day) does not.
	rec := f.postJSON(t, "/api/v1/approvals/"+filed.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true, "once": true, "narrow": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve once = %d %s", rec.Code, rec.Body)
	}
	exc, _ := decode(t, rec.Body)["exception"].(map[string]any)
	if exc == nil || exc["once"] != true || exc["duration"] != "1d" {
		t.Errorf("grant = %v", exc)
	}
	decided, _ := f.env.DB.ListDecidedApprovals(ctx, f.tenantA.ID, 0)
	if len(decided) != 1 || !decided[0].GrantedOnce {
		t.Errorf("decided = %+v", decided)
	}
	rows := f.auditActions(t, f.tenantA.ID, "approval.decide")
	if len(rows) != 1 || !strings.Contains(string(rows[0].Detail), `"once":true`) {
		t.Errorf("audit = %+v", rows)
	}
}

// GA1: adding a domain gives the TXT record; Verify really asks DNS and only
// a record carrying this domain's token verifies it; the domain then counts
// as corporate. Owner/admin only, audited, and per tenant.
func TestDomainVerificationChecksTheTXTRecord(t *testing.T) {
	f, dns := newP3Fixture(t)
	dom := uniqueDomain()

	if rec := f.postJSON(t, "/api/v1/domains", "token-a-analyst", map[string]any{"domain": dom}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst add = %d, want 403", rec.Code)
	}
	for _, bad := range []string{"gmail.com", "*." + dom, "not a domain", ""} {
		if rec := f.postJSON(t, "/api/v1/domains", "token-a", map[string]any{"domain": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("add %q = %d, want 400", bad, rec.Code)
		}
	}
	rec := f.postJSON(t, "/api/v1/domains", "token-a", map[string]any{"domain": " @" + strings.ToUpper(dom) + " "})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	d := decode(t, rec.Body)
	id, value := d["id"].(string), d["record_value"].(string)
	if d["domain"] != dom || d["record_name"] != dom ||
		!strings.HasPrefix(value, "dssone-verification=") || d["verified_at"] != nil {
		t.Fatalf("added = %v", d)
	}
	if rec := f.postJSON(t, "/api/v1/domains", "token-a", map[string]any{"domain": dom}); rec.Code != http.StatusConflict {
		t.Errorf("second add = %d, want 409", rec.Code)
	}

	verify := func(token string) (int, map[string]any) {
		rec := f.postJSON(t, "/api/v1/domains/"+id+"/verify", token, map[string]any{})
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		return rec.Code, decode(t, rec.Body)
	}
	// No records at all yet.
	if code, body := verify("token-a"); code != http.StatusOK || body["verified_at"] != nil ||
		!strings.Contains(body["last_error"].(string), "No TXT records") {
		t.Fatalf("verify with nothing published = %d %v", code, body)
	}
	// Someone else's verification value, and unrelated records: not enough.
	dns.set(dom, "v=spf1 -all", "dssone-verification=somebody-elses-token")
	if _, body := verify("token-a"); body["verified_at"] != nil || !strings.Contains(body["last_error"].(string), "does not match") {
		t.Fatalf("verify with the wrong value = %v", body)
	}
	if code, _ := verify("token-a-analyst"); code != http.StatusForbidden {
		t.Errorf("analyst verify = %d, want 403", code)
	}
	if code, _ := verify("token-b"); code != http.StatusNotFound {
		t.Errorf("tenant B verify = %d, want 404", code)
	}
	// The real record.
	dns.set(dom, "v=spf1 -all", "  "+value+" ")
	code, body := verify("token-a")
	if code != http.StatusOK || body["verified_at"] == nil || body["last_error"] != nil {
		t.Fatalf("verify with the record = %d %v", code, body)
	}
	if len(dns.asked) != 3 || dns.asked[0] != dom {
		t.Errorf("DNS asked %v", dns.asked)
	}
	corp := decode(t, f.do(t, http.MethodGet, "/api/v1/corporate-domains", "token-a").Body)["corporate_domains"].([]any)
	if len(corp) != 1 || corp[0] != dom {
		t.Errorf("corporate domains = %v, want the verified domain", corp)
	}
	checks := f.auditActions(t, f.tenantA.ID, "domain.verify")
	if len(checks) != 3 || len(f.auditActions(t, f.tenantA.ID, "domain.add")) != 1 {
		t.Errorf("audit: %d verify rows", len(checks))
	}

	// Tenant B can't verify the same domain even with its own record.
	recB := f.postJSON(t, "/api/v1/domains", "token-b", map[string]any{"domain": dom})
	if recB.Code != http.StatusCreated {
		t.Fatalf("tenant B add = %d", recB.Code)
	}
	dB := decode(t, recB.Body)
	dns.set(dom, value, dB["record_value"].(string))
	if rec := f.postJSON(t, "/api/v1/domains/"+dB["id"].(string)+"/verify", "token-b", map[string]any{}); rec.Code != http.StatusConflict {
		t.Errorf("tenant B verify = %d, want 409", rec.Code)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/domains", "token-b").Body)["domains"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["verified_at"] != nil {
		t.Errorf("tenant B's list = %v", list)
	}

	// Onboarding's first row is now done.
	steps := f.onboarding(t, "token-a")["steps"].([]any)
	first := steps[0].(map[string]any)
	if first["id"] != "verify_domain" || first["done"] != true || !strings.Contains(first["detail"].(string), dom+" verified") {
		t.Errorf("verify_domain step = %v", first)
	}

	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/domains/"+id, "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B delete = %d, want 404", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/domains/"+id, "token-a",
		map[string]any{"reason": strings.Repeat("x", 501)}); rec.Code != http.StatusBadRequest {
		t.Errorf("over-long reason = %d, want 400", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/domains/"+id, "token-a",
		map[string]any{"reason": "Divested business unit"}); rec.Code != http.StatusNoContent {
		t.Errorf("delete = %d", rec.Code)
	}
	// The reason is in the audit entry, beside whether it was verified (I-1).
	entries := f.auditActions(t, f.tenantA.ID, "domain.remove")
	if len(entries) != 1 || !strings.Contains(string(entries[0].Detail), `"reason":"Divested business unit"`) ||
		!strings.Contains(string(entries[0].Detail), `"was_verified":true`) {
		t.Errorf("domain.remove audit = %+v", entries)
	}
}

// A DNS server that does not answer is said so, and nothing is verified.
func TestDomainVerificationReportsALookupFailure(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.LookupTXT = func(context.Context, string) ([]string, error) { return nil, errors.New("i/o timeout") }
	})
	d := decode(t, f.postJSON(t, "/api/v1/domains", "token-a", map[string]any{"domain": "alpha.example"}).Body)
	body := decode(t, f.postJSON(t, "/api/v1/domains/"+d["id"].(string)+"/verify", "token-a", map[string]any{}).Body)
	if body["verified_at"] != nil || !strings.Contains(body["last_error"].(string), "did not answer") {
		t.Errorf("verify = %v", body)
	}
}

// GA8: email-first discovery answers by domain only -- the same answer for
// every address at a domain, account or not -- and is rate limited.
func TestSignInDiscoveryAnswersByDomainOnly(t *testing.T) {
	f, dns := newP3Fixture(t)
	ctx := context.Background()
	dom := uniqueDomain()
	d := decode(t, f.postJSON(t, "/api/v1/domains", "token-a", map[string]any{"domain": dom}).Body)
	dns.set(dom, d["record_value"].(string))
	if rec := f.postJSON(t, "/api/v1/domains/"+d["id"].(string)+"/verify", "token-a", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("verify = %d", rec.Code)
	}

	methods := func(email string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/auth/methods?email="+email, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("methods(%s) = %d %s", email, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	member := methods("admin@" + dom)                          // has an account
	stranger := methods("nobody-here@" + strings.ToUpper(dom)) // has none
	if member["discovered"] != true || member["tenant"] != f.tenantA.Slug || member["domain"] != dom {
		t.Fatalf("member = %v", member)
	}
	for k, v := range member {
		if stranger[k] != v {
			t.Errorf("%s: %v for a member, %v for a stranger -- discovery must not tell them apart", k, v, stranger[k])
		}
	}
	unknown := methods("someone@unverified.example")
	if unknown["discovered"] != nil || unknown["tenant"] != nil {
		t.Errorf("unverified domain = %v", unknown)
	}
	if bad := methods("not-an-address"); bad["discovered"] != nil || bad["domain"] != nil {
		t.Errorf("malformed = %v", bad)
	}
	// No user row was read or created by asking.
	if _, err := f.env.DB.MemberByEmail(ctx, f.tenantA.ID, "nobody-here@"+dom); err == nil {
		t.Error("discovery created an account")
	}

	limited := false
	for range 40 {
		if rec := f.do(t, http.MethodGet, "/api/v1/auth/methods?email=x@"+dom, ""); rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("discovery was never rate limited")
	}
	// The plain methods call (no email) is not counted against it.
	if rec := f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, ""); rec.Code != http.StatusOK {
		t.Errorf("methods by tenant after the limit = %d", rec.Code)
	}
}

// GA4: the feed takes category, kind, since and before, and counts unread
// per tab over everything, each person only their own.
func TestTheInboxFiltersAndCountsPerCategory(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	users, err := f.env.DB.ListUsers(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	var admin uuid.UUID
	for _, u := range users {
		if u.Email == "admin@alpha.example" {
			admin = u.ID
		}
	}
	now := time.Now().UTC()
	if err := f.env.DB.InsertNotifications(ctx, f.tenantA.ID, []store.Notification{
		{UserID: admin, Kind: "incident.overdue", Title: "4 incidents passed their SLA", CreatedAt: now.Add(-time.Hour)},
		{UserID: admin, Kind: "patch.kev", Title: "KB5051987 is known exploited (KEV)", CreatedAt: now.Add(-2 * time.Hour)},
		{UserID: admin, Kind: "approval.requested", Title: "vikram asked", CreatedAt: now.Add(-3 * time.Hour)},
		{UserID: admin, Kind: "member.joined", Title: "anita joined", CreatedAt: now.Add(-9 * 24 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	get := func(q string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/me/notifications"+q, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", q, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	all := get("?limit=1")
	counts := all["unread_by_category"].(map[string]any)
	if all["unread"] != float64(4) || all["matching"] != float64(4) || len(all["notifications"].([]any)) != 1 ||
		counts["incidents"] != float64(1) || counts["fleet"] != float64(1) || counts["requests"] != float64(1) ||
		counts["system"] != float64(1) || counts["all"] != float64(4) {
		t.Errorf("all = %v", all)
	}
	if fleet := get("?category=fleet"); fleet["matching"] != float64(1) {
		t.Errorf("fleet = %v", fleet)
	}
	since := now.Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	if week := get("?since=" + since); week["matching"] != float64(3) {
		t.Errorf("last 7 days = %v", week["matching"])
	}
	if k := get("?kind=incident.overdue,approval.requested"); k["matching"] != float64(2) {
		t.Errorf("kinds = %v", k["matching"])
	}
	for _, bad := range []string{"?category=nope", "?since=yesterday"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/me/notifications"+bad, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, rec.Code)
		}
	}
	// Another person's feed is theirs.
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications", "token-a-analyst").Body); other["unread"] != float64(0) {
		t.Errorf("analyst sees %v unread", other["unread"])
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications", "token-b").Body); other["unread"] != float64(0) {
		t.Errorf("tenant B sees %v unread", other["unread"])
	}
}

// GA2: the alerts row is done once a workspace route is on.
func TestOnboardingAlertsRowFollowsTheRoutes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stepOf := func(id string) map[string]any {
		for _, s := range f.onboarding(t, "token-a")["steps"].([]any) {
			if m := s.(map[string]any); m["id"] == id {
				return m
			}
		}
		t.Fatalf("no %s step", id)
		return nil
	}
	if st := stepOf("alerts_routed"); st["done"] != false || st["optional"] == true {
		t.Fatalf("before a route = %v", st)
	}
	if _, err := f.env.DB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: f.tenantA.ID, Kind: "email", Destination: "soc@alpha.example",
		Events: []string{"incident.critical"}, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if st := stepOf("alerts_routed"); st["done"] != true {
		t.Errorf("after a route = %v", st)
	}
}
