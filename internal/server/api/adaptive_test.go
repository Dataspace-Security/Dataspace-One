package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Risk-adaptive DLP through the API: the owner alone switches it on, admins
// add watches and lift blocks, admins and the auditor read, analysts do not,
// one tenant never sees or touches another's, every change is audited, and a
// change reaches the served bundle.

func adaptiveFixture(t *testing.T) *fixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f
}

func (f *fixture) policyWith(t *testing.T, name, verdict string) string {
	t.Helper()
	// browser_upload, not usb: a warn or justify verdict can only be asked on
	// a channel where the employee sees the prompt (the browser host), so the
	// save-time channel check rejects these verdicts on usb. These tests are
	// about the watchlist / escalation / strict-repeat machinery, which does
	// not care which channel the rule fires on.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": name, "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"browser_upload"}},
			"action": map[string]any{"verdict": verdict},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)["ID"].(string)
}

func (f *fixture) auditActions(t *testing.T, tenantID uuid.UUID, action string) []store.AuditEntry {
	t.Helper()
	entries, err := f.env.DB.ListAuditEntries(context.Background(), tenantID, store.AuditFilter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestAdaptiveSettingsAreOffByDefaultAndTheOwnersToChange(t *testing.T) {
	f := adaptiveFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/adaptive/settings", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["watchlist_enabled"] != false || body["strict_repeat_enabled"] != false ||
		body["strict_repeat_threshold"] != float64(3) || body["can_configure"] != false || body["can_manage"] != true {
		t.Errorf("defaults = %v", body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/adaptive/settings", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor GET = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/adaptive/settings", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst GET = %d, want 403", rec.Code)
	}

	on := map[string]any{"watchlist_enabled": true, "strict_repeat_enabled": true, "strict_repeat_threshold": 4}
	for _, tok := range []string{"token-a", "token-a-analyst", "token-a-auditor", "token-b"} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", tok, on); rec.Code != http.StatusForbidden {
			t.Errorf("%s PUT = %d, want 403", tok, rec.Code)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner",
		map[string]any{"strict_repeat_threshold": 0}); rec.Code != http.StatusBadRequest {
		t.Errorf("threshold 0 = %d, want 400", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner", on)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner PUT = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["watchlist_enabled"] != true || body["strict_repeat_threshold"] != float64(4) {
		t.Errorf("after PUT = %v", body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "adaptive.configure")); n != 1 {
		t.Errorf("configure audited %d times, want 1", n)
	}

	// Tenant B is untouched.
	b, err := f.env.DB.AdaptiveSettings(context.Background(), f.tenantB.ID)
	if err != nil || b.WatchlistEnabled || b.StrictRepeatEnabled {
		t.Errorf("tenant B settings = %+v, %v", b, err)
	}
}

func TestWatchlistLifecycle(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := context.Background()
	warnID := f.policyWith(t, "Warn on uploads", "warn")
	blockID := f.policyWith(t, "Block on uploads", "block")
	group, err := f.env.DB.CreateDeviceGroup(ctx, f.tenantA.ID, "Notice period")
	if err != nil {
		t.Fatal(err)
	}
	groupB, err := f.env.DB.CreateDeviceGroup(ctx, f.tenantB.ID, "Theirs")
	if err != nil {
		t.Fatal(err)
	}
	leaver, err := f.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: f.tenantA.ID, MachineID: "leaver", Hostname: "leaver-laptop", OS: "windows",
		DeviceGroupID: &group.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.publish(t, map[string]any{"note": "first"})

	watch := func(groupID, policyID, verdict string, days int) map[string]any {
		return map[string]any{
			"device_group_id": groupID, "label": "Notice period", "days": days,
			"rules": []map[string]any{{"policy_id": policyID, "verdict": verdict}},
		}
	}
	good := watch(group.ID.String(), warnID, "block", 30)

	// Off until the owner switches it on.
	if rec := f.postJSON(t, "/api/v1/adaptive/watchlist", "token-a", good); rec.Code != http.StatusConflict {
		t.Fatalf("watch while off = %d, want 409", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner",
		map[string]any{"watchlist_enabled": true}); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}

	if rec := f.postJSON(t, "/api/v1/adaptive/watchlist", "token-a-analyst", good); rec.Code != http.StatusForbidden {
		t.Errorf("analyst create = %d, want 403", rec.Code)
	}
	for name, bad := range map[string]map[string]any{
		"not stricter":    watch(group.ID.String(), blockID, "block", 30),
		"loosening":       watch(group.ID.String(), blockID, "justify", 30),
		"unknown verdict": watch(group.ID.String(), warnID, "quarantine", 30),
		"another's group": watch(groupB.ID.String(), warnID, "block", 30),
		"no window":       watch(group.ID.String(), warnID, "block", 0),
		"window too long": watch(group.ID.String(), warnID, "block", store.MaxWatchDays+1),
		"unknown policy":  watch(group.ID.String(), uuid.NewString(), "block", 30),
	} {
		if rec := f.postJSON(t, "/api/v1/adaptive/watchlist", "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: create = %d %s, want 400", name, rec.Code, rec.Body)
		}
	}

	rec := f.postJSON(t, "/api/v1/adaptive/watchlist", "token-a", good)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	w := body["watch"].(map[string]any)
	id := w["id"].(string)
	refresh := body["refresh"].(map[string]any)
	if refresh["ok"] != true || len(refresh["versions"].([]any)) == 0 {
		t.Errorf("refresh = %v, want the tenant-wide bundle re-signed", refresh)
	}

	// The served tenant-wide bundle now holds the group to block, scoped to
	// the group's device so it reaches no other.
	latest, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var served policy.Bundle
	if err := json.Unmarshal(latest.Payload, &served); err != nil {
		t.Fatal(err)
	}
	if len(served.Overrides) != 1 || served.Overrides[0].PolicyID != warnID ||
		served.Overrides[0].Verdict != policy.Block || len(served.Overrides[0].Devices) != 1 ||
		served.Overrides[0].Devices[0] != leaver.ID.String() {
		t.Errorf("served overrides = %+v, want block on the warn policy for the leaver's device only", served.Overrides)
	}

	// Readable by admins and the auditor, not analysts, not tenant B.
	for tok, want := range map[string]int{"token-a": 1, "token-a-auditor": 1, "token-b": 0} {
		rec := f.do(t, http.MethodGet, "/api/v1/adaptive/watchlist", tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s list = %d", tok, rec.Code)
		}
		if n := len(decode(t, rec.Body)["watches"].([]any)); n != want {
			t.Errorf("%s sees %d watches, want %d", tok, n, want)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/adaptive/watchlist", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst list = %d, want 403", rec.Code)
	}

	// Revoke: not by another tenant, once by an admin, and audited.
	if rec := f.postJSON(t, "/api/v1/adaptive/watchlist/"+id+"/revoke", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B revoke = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/adaptive/watchlist/"+id+"/revoke", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/adaptive/watchlist/"+id+"/revoke", "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("second revoke = %d, want 409", rec.Code)
	}
	if len(f.auditActions(t, f.tenantA.ID, "adaptive.watch.create")) != 1 ||
		len(f.auditActions(t, f.tenantA.ID, "adaptive.watch.revoke")) != 1 {
		t.Error("create and revoke are not both audited")
	}
}

func TestEscalationsListAndLift(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := context.Background()
	pid := f.policyWith(t, "Justify on uploads", "justify")
	f.publish(t, map[string]any{"note": "first"})
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner",
		map[string]any{"strict_repeat_enabled": true}); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	e, opened, err := f.env.DB.OpenEscalation(ctx, f.tenantA.ID, store.RepeatCandidate{
		PolicyID: uuid.MustParse(pid), ActorUser: "samiran@bank.example", Count: 3,
	}, time.Now())
	if err != nil || !opened {
		t.Fatalf("open: %v %v", opened, err)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/adaptive/escalations", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	list := decode(t, rec.Body)["escalations"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["actor_user"] != "samiran@bank.example" ||
		list[0].(map[string]any)["policy_name"] != "Justify on uploads" {
		t.Errorf("list = %v", list)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/adaptive/escalations", "token-b"); len(decode(t, rec.Body)["escalations"].([]any)) != 0 {
		t.Error("tenant B sees tenant A's blocks")
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/adaptive/escalations", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst list = %d, want 403", rec.Code)
	}

	path := "/api/v1/adaptive/escalations/" + e.ID.String() + "/lift"
	if rec := f.postJSON(t, path, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst lift = %d", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B lift = %d, want 404", rec.Code)
	}
	rec = f.postJSON(t, path, "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("lift = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["escalation"].(map[string]any)["lifted_at"] == nil {
		t.Errorf("lift response = %v", body)
	}
	if rec := f.postJSON(t, path, "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("second lift = %d, want 409", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "adaptive.strict_repeat.lift")); n != 1 {
		t.Errorf("lift audited %d times", n)
	}

	// Lifted: the served bundle no longer carries it.
	latest, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var served policy.Bundle
	if err := json.Unmarshal(latest.Payload, &served); err != nil {
		t.Fatal(err)
	}
	if len(served.Overrides) != 0 {
		t.Errorf("served overrides after lift = %+v", served.Overrides)
	}
}

// A block names the person it blocks: the list and the lift response both
// follow the pseudonym rule every list follows.
func TestEscalationsFollowThePseudonymRule(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := context.Background()
	var ids []uuid.UUID
	for _, name := range []string{"Justify one", "Justify two", "Justify three"} {
		pid := f.policyWith(t, name, "justify")
		e, opened, err := f.env.DB.OpenEscalation(ctx, f.tenantA.ID, store.RepeatCandidate{
			PolicyID: uuid.MustParse(pid), ActorUser: "samiran@bank.example", Count: 3,
		}, time.Now())
		if err != nil || !opened {
			t.Fatalf("open: %v %v", opened, err)
		}
		ids = append(ids, e.ID)
	}
	f.publish(t, map[string]any{"note": "first"})
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner",
		map[string]any{"strict_repeat_enabled": true}); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	f.pseudonymsOnOnePerson(t)

	listed := func(token string) []string {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/adaptive/escalations", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s list = %d %s", token, rec.Code, rec.Body)
		}
		var users []string
		for _, raw := range decode(t, rec.Body)["escalations"].([]any) {
			users = append(users, raw.(map[string]any)["actor_user"].(string))
		}
		return users
	}
	lift := func(id uuid.UUID, token string) string {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/adaptive/escalations/"+id.String()+"/lift", token, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s lift = %d %s", token, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["escalation"].(map[string]any)["actor_user"].(string)
	}

	var pseudonym string
	for _, token := range []string{"token-a", "token-a-auditor"} {
		for _, u := range listed(token) {
			if !pseudonymShape.MatchString(u) || (pseudonym != "" && u != pseudonym) {
				t.Errorf("%s list actor_user = %q, want one stable pseudonym", token, u)
			}
			pseudonym = u
		}
	}
	for _, u := range listed("token-a-owner") {
		if u != "samiran@bank.example" {
			t.Errorf("owner list actor_user = %q, want the recorded user", u)
		}
	}
	// The lift response is shown as the list shows it.
	if got := lift(ids[0], "token-a"); got != pseudonym {
		t.Errorf("admin lift response actor_user = %q, want %q", got, pseudonym)
	}
	if got := lift(ids[1], "token-a-owner"); got != "samiran@bank.example" {
		t.Errorf("owner lift response actor_user = %q, want the recorded user", got)
	}

	// Pseudonyms off: the recorded user, as before.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner", map[string]any{"pseudonymise_users": false}); rec.Code != http.StatusOK {
		t.Fatalf("pseudonyms off = %d %s", rec.Code, rec.Body)
	}
	for _, token := range []string{"token-a-owner", "token-a", "token-a-auditor"} {
		for _, u := range listed(token) {
			if u != "samiran@bank.example" {
				t.Errorf("pseudonyms off: %s list actor_user = %q", token, u)
			}
		}
	}
	if got := lift(ids[2], "token-a"); got != "samiran@bank.example" {
		t.Errorf("pseudonyms off: admin lift response actor_user = %q", got)
	}
}

// Turning the switch on ships the blocks in force; turning it off takes
// them out of what devices are served.
func TestStrictRepeatSwitchControlsWhatShips(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := context.Background()
	pid := f.policyWith(t, "Justify on uploads", "justify")
	f.publish(t, map[string]any{"note": "first"})
	if _, _, err := f.env.DB.OpenEscalation(ctx, f.tenantA.ID, store.RepeatCandidate{
		PolicyID: uuid.MustParse(pid), ActorUser: "samiran@bank.example", Count: 3,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	served := func() []policy.Override {
		latest, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		var b policy.Bundle
		if err := json.Unmarshal(latest.Payload, &b); err != nil {
			t.Fatal(err)
		}
		return b.Overrides
	}
	for _, on := range []bool{true, false} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/adaptive/settings", "token-a-owner",
			map[string]any{"strict_repeat_enabled": on}); rec.Code != http.StatusOK {
			t.Fatal(rec.Body)
		}
		if got := served(); (len(got) == 1) != on {
			t.Errorf("switch %v: served overrides %+v", on, got)
		}
	}
}
