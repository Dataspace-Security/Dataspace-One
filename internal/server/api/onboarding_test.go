package api_test

import (
	"context"
	"github.com/google/uuid"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The welcome checklist. The property worth pinning is that every step is
// derived: a tenant that has done nothing reads as nothing done, a tenant
// that has done everything reads as complete, and nothing in between is a
// flag anybody could tick by hand. Dismissal is the one stored fact, and it
// belongs to a user, not a tenant.

// layeredVerifier lets a test add principals on top of the fixture's own
// stub, for a tenant the fixture does not create. A map, so a principal can
// be added after the server is built.
type layeredVerifier struct {
	extra stubVerifier
	base  api.TokenVerifier
}

func (v layeredVerifier) Verify(ctx context.Context, token string) (tenancy.Principal, error) {
	if p, ok := v.extra[token]; ok {
		return p, nil
	}
	return v.base.Verify(ctx, token)
}

// freshFixture is newFixture plus a third tenant with exactly one owner and
// nothing else: no device, no policy, no event. Its token is "token-fresh".
func freshFixture(t *testing.T) (*fixture, store.Tenant) {
	t.Helper()
	extra := stubVerifier{}
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Auth = layeredVerifier{extra: extra, base: o.Auth}
	})
	fresh := f.env.NewTenant(t, "gamma-fresh")
	owner, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: fresh.ID, Email: "owner@gamma.example", Role: "owner",
	})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	extra["token-fresh"] = tenancy.Principal{
		UserID: owner.ID, TenantID: fresh.ID, Email: owner.Email, Role: "owner",
	}
	return f, fresh
}

func (f *fixture) onboarding(t *testing.T, token string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/onboarding", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/onboarding as %s: %d %s", token, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// steps indexes the response's steps by id.
func steps(t *testing.T, body map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	raw, ok := body["steps"].([]any)
	if !ok {
		t.Fatalf("no steps in %v", body)
	}
	for _, s := range raw {
		step := s.(map[string]any)
		out[step["id"].(string)] = step
	}
	return out
}

func TestAFreshTenantHasDoneNothing(t *testing.T) {
	f, _ := freshFixture(t)

	body := f.onboarding(t, "token-fresh")
	if body["complete"] != false {
		t.Errorf("complete = %v on a tenant with nothing in it", body["complete"])
	}
	if body["dismissed"] != false {
		t.Errorf("dismissed = %v before anybody dismissed it", body["dismissed"])
	}
	if body["mode"] != "monitor" {
		t.Errorf("mode = %v, want monitor by default", body["mode"])
	}

	got := steps(t, body)
	for _, id := range []string{
		"install_agent", "publish_bundle", "first_event",
		"enforcement_mode", "invite_team", "siem_or_ticketing",
	} {
		step, ok := got[id]
		if !ok {
			t.Errorf("step %s missing", id)
			continue
		}
		if step["done"] != false {
			t.Errorf("step %s done = %v on a fresh tenant", id, step["done"])
		}
		if detail, _ := step["detail"].(string); detail == "" {
			t.Errorf("step %s has no detail", id)
		}
	}
	if got["enforcement_mode"]["optional"] != true || got["siem_or_ticketing"]["optional"] != true {
		t.Error("enforcement and integrations should be optional steps")
	}
	if got["install_agent"]["optional"] == true {
		t.Error("installing the agent is not optional")
	}
}

// The steps are in the order the console walks them, so a stepper can take
// the list as-is.
func TestOnboardingStepsAreOrdered(t *testing.T) {
	f := newFixture(t)
	raw := f.onboarding(t, "token-a")["steps"].([]any)

	// The welcome page's six rows, then the two facts shown inside them
	// (gaps-p3, GA2).
	want := []string{"verify_domain", "invite_team", "install_agent", "publish_bundle",
		"siem_or_ticketing", "alerts_routed", "first_event", "enforcement_mode"}
	if len(raw) != len(want) {
		t.Fatalf("%d steps, want %d", len(raw), len(want))
	}
	for i, id := range want {
		if got := raw[i].(map[string]any)["id"]; got != id {
			t.Errorf("step %d = %v, want %s", i, got, id)
		}
	}
}

func TestOnboardingDerivesEveryStepFromRealState(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// The fixture enrols a device but it has never checked in; four human
	// users exist. So before anything else: invite_team done, nothing else.
	got := steps(t, f.onboarding(t, "token-a"))
	if got["install_agent"]["done"] != false {
		t.Errorf("install_agent done before any heartbeat: %v", got["install_agent"]["detail"])
	}
	if got["invite_team"]["done"] != true {
		t.Errorf("invite_team not done with four users: %v", got["invite_team"]["detail"])
	}

	// A heartbeat is the agent running, which is what the first step waits for.
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, devices[0].ID, time.Now(), 0, store.DeviceHealth{}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	// Publishing through the real endpoint, so a bundle row exists the way
	// the Bundles page would create it. No policy exists, so it is an empty
	// publish and has to say so.
	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{"allow_empty": true}); rec.Code != http.StatusCreated {
		t.Fatalf("publish: %d %s", rec.Code, rec.Body)
	}

	f.seedEvent(t, store.IncomingEvent{
		EventID: "first", Channel: "usb", Operation: "copy", Verdict: "log",
		OccurredAt: time.Now().Add(-time.Minute),
	})

	if _, err := f.env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: f.tenantA.ID, Name: "splunk", Kind: "syslog_tcp",
		URL: "collector.alpha.example:514", Enabled: true,
	}, nil); err != nil {
		t.Fatalf("put siem destination: %v", err)
	}

	// The two rows the welcome page added (gaps-p3): a verified domain and
	// a workspace route. Neither done yet, so the checklist is not complete.
	if body := f.onboarding(t, "token-a"); body["complete"] != false {
		t.Errorf("complete = %v without a verified domain or a route", body["complete"])
	}
	by := uuid.New()
	dom, err := f.env.DB.AddTenantDomain(ctx, f.tenantA.ID, "onb-"+uuid.NewString()[:8]+".example", "0123456789abcdef0123", by)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.RecordDomainCheck(ctx, f.tenantA.ID, dom.ID, true, "", by, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: f.tenantA.ID, Kind: "email", Destination: "soc@alpha.example",
		Events: []string{"incident.critical"}, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}

	body := f.onboarding(t, "token-a")
	got = steps(t, body)
	for _, id := range []string{"verify_domain", "install_agent", "publish_bundle", "first_event", "invite_team",
		"siem_or_ticketing", "alerts_routed"} {
		if got[id]["done"] != true {
			t.Errorf("step %s not done: %v", id, got[id]["detail"])
		}
	}
	if body["complete"] != true {
		t.Errorf("complete = %v with every required step done", body["complete"])
	}
	// Monitor mode is the default and must not hold completion back.
	if body["mode"] != "monitor" || got["enforcement_mode"]["done"] != false {
		t.Errorf("mode = %v, enforcement step = %v; want monitor and not done",
			body["mode"], got["enforcement_mode"])
	}
	if detail := got["publish_bundle"]["detail"].(string); !containsFold(detail, "v1") {
		t.Errorf("publish detail %q does not name the version", detail)
	}
}

func TestOnboardingIsReadableByEveryRole(t *testing.T) {
	f := newFixture(t)

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/onboarding", token); rec.Code != http.StatusOK {
			t.Errorf("%s got %d, want 200", token, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/onboarding", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous got %d, want 401", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/onboarding/dismiss", "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous dismiss got %d, want 401", rec.Code)
	}
}

// One tenant's progress is not another's. Tenant A's heartbeat and users
// must not light tenant B's steps.
func TestOnboardingIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, devices[0].ID, time.Now(), 0, store.DeviceHealth{}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	got := steps(t, f.onboarding(t, "token-b"))
	if got["install_agent"]["done"] != false {
		t.Errorf("tenant B sees tenant A's heartbeat: %v", got["install_agent"]["detail"])
	}
	if got["invite_team"]["done"] != false {
		t.Errorf("tenant B, with one user, sees invite_team done: %v", got["invite_team"]["detail"])
	}
}

func TestDismissingOnboardingIsPerUserAndAudited(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/onboarding/dismiss", "token-a-analyst", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", rec.Code, rec.Body)
	}
	if decode(t, rec.Body)["dismissed"] != true {
		t.Error("dismiss did not report dismissed")
	}

	if body := f.onboarding(t, "token-a-analyst"); body["dismissed"] != true {
		t.Error("the analyst's own view does not show the dismissal")
	}
	// The admin in the same tenant has not said anything.
	if body := f.onboarding(t, "token-a"); body["dismissed"] != false {
		t.Error("one user's dismissal leaked to another user")
	}

	if n := f.countAudit(t, "onboarding.dismiss"); n != 1 {
		t.Errorf("audit rows for onboarding.dismiss = %d, want 1", n)
	}

	// Dismissing twice keeps the first timestamp: the record says when they
	// first said no, not when they last reloaded the page.
	first := f.onboarding(t, "token-a-analyst")["dismissed_at"]
	time.Sleep(10 * time.Millisecond)
	if rec := f.postJSON(t, "/api/v1/onboarding/dismiss", "token-a-analyst", nil); rec.Code != http.StatusOK {
		t.Fatalf("second dismiss: %d %s", rec.Code, rec.Body)
	}
	if again := f.onboarding(t, "token-a-analyst")["dismissed_at"]; again != first {
		t.Errorf("dismissed_at moved from %v to %v on a second dismiss", first, again)
	}

	// "Show on Overview again" undoes the skip, for this user only, audited.
	if rec := f.postJSON(t, "/api/v1/onboarding/restore", "token-a-analyst", nil); rec.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if body := f.onboarding(t, "token-a-analyst"); body["dismissed"] != false || body["dismissed_at"] != nil {
		t.Errorf("after restore the analyst's view = dismissed %v at %v", body["dismissed"], body["dismissed_at"])
	}
	if n := f.countAudit(t, "onboarding.restore"); n != 1 {
		t.Errorf("audit rows for onboarding.restore = %d, want 1", n)
	}
	if rec := f.postJSON(t, "/api/v1/onboarding/restore", "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("restore without a session = %d, want 401", rec.Code)
	}
}
