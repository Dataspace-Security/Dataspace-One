package api_test

// gaps-p5: the policies list summary, discarding a draft, template
// provenance and frameworks, directory-group scope, message extras, the
// rollout history, per-device rollout detail and per-ring gates.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (f *fixture) seedPolicyEvent(t *testing.T, tenant store.Tenant, policyID string, ago time.Duration) {
	t.Helper()
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}
	pid := uuid.MustParse(policyID)
	v := 1
	if _, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now().Add(-ago),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", PolicyID: &pid, PolicyVersion: &v,
		DedupeKey: "p5-" + uuid.NewString(), Severity: "low",
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatalf("ingest event: %v", err)
	}
}

func summaryFor(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	for _, raw := range body["policies"].([]any) {
		row := raw.(map[string]any)
		if row["id"] == id {
			return row
		}
	}
	return nil
}

func TestPolicySummaryCountsMatchesInTheRangeAndWhoChangedIt(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Block USB", "severity": "high", "eval_order": 10, "enabled": true,
		"description": "  Aadhaar and PAN never leave on USB sticks.  ",
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["ID"].(string)

	f.seedPolicyEvent(t, f.tenantA, id, time.Hour)
	f.seedPolicyEvent(t, f.tenantA, id, 2*24*time.Hour)
	f.seedPolicyEvent(t, f.tenantA, id, 10*24*time.Hour) // outside 7d

	rec = f.do(t, http.MethodGet, "/api/v1/policies/summary?range=7d", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	row := summaryFor(t, body, id)
	if row == nil {
		t.Fatalf("no summary for the policy: %v", body)
	}
	if row["matches"] != float64(2) || body["total_matches"] != float64(2) {
		t.Errorf("7d matches = %v total %v, want 2", row["matches"], body["total_matches"])
	}
	if row["description"] != "Aadhaar and PAN never leave on USB sticks." {
		t.Errorf("description = %q, want it trimmed", row["description"])
	}
	if row["last_changed_by"] != "admin@alpha.example" || row["last_change"] != "policy.create" {
		t.Errorf("last change = %v by %v", row["last_change"], row["last_changed_by"])
	}

	rec = f.do(t, http.MethodGet, "/api/v1/policies/summary?range=30d", "token-a")
	if got := summaryFor(t, decode(t, rec.Body), id); got["matches"] != float64(3) {
		t.Errorf("30d matches = %v, want 3", got["matches"])
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policies/summary?range=1y", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad range = %d, want 400", rec.Code)
	}

	// A switch counts as a change.
	if rec := f.postJSON(t, "/api/v1/policies/"+id+"/enabled", "token-a", map[string]any{"enabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("enable = %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/policies/summary", "token-a")
	if got := summaryFor(t, decode(t, rec.Body), id); got["last_change"] != "policy.enable" {
		t.Errorf("last change after enable = %v", got["last_change"])
	}

	// Tenant isolation: B sees nothing of A's.
	rec = f.do(t, http.MethodGet, "/api/v1/policies/summary", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("B summary = %d", rec.Code)
	}
	if got := summaryFor(t, decode(t, rec.Body), id); got != nil {
		t.Errorf("tenant B sees tenant A's policy summary: %v", got)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policies/summary", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", rec.Code)
	}

	// An over-long description is a 400, not a 500.
	long := make([]byte, 301)
	for i := range long {
		long[i] = 'a'
	}
	rec = f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Too long", "enabled": false, "description": string(long),
		"document": map[string]any{"match": map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "log"}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("long description = %d, want 400", rec.Code)
	}
}

// TestDiscardingADraftNeverTouchesTheLiveBundle: the policy goes back to the
// version devices run, nothing is published, no rollout moves, and the
// draft's versions stay on record.
func TestDiscardingADraftNeverTouchesTheLiveBundle(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})

	// Nothing to discard yet.
	if rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("discard with no draft = %d %s, want 409", rec.Code, rec.Body)
	}

	f.updatePolicy(t, id, "Block USB sticks", "block")
	f.updatePolicy(t, id, "Block USB sticks v3", "block")
	if st := policyStateOf(f.pending(t, "token-a", ""), id); st["state"] != "changed" {
		t.Fatalf("after editing, state = %v, want changed", st)
	}
	bundlesBefore := f.bundleCount(t)
	rolloutsBefore := f.rollingRollouts(t)

	// Role gate and tenant isolation.
	if rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst discard = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B discarding A's policy = %d, want 404", rec.Code)
	}

	rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("discard = %d %s", rec.Code, rec.Body)
	}
	res := decode(t, rec.Body)
	if res["from"] != float64(3) || res["to"] != float64(1) {
		t.Errorf("discard = %v, want from 3 to 1", res)
	}

	if got := f.bundleCount(t); got != bundlesBefore {
		t.Errorf("a discard published something: %d bundles, was %d", got, bundlesBefore)
	}
	after := f.rollingRollouts(t)
	if len(after) != len(rolloutsBefore) || (len(after) > 0 &&
		(after[0]["id"] != rolloutsBefore[0]["id"] || after[0]["ring"] != rolloutsBefore[0]["ring"])) {
		t.Errorf("a discard moved a rollout: before %v after %v", rolloutsBefore, after)
	}
	if st := policyStateOf(f.pending(t, "token-a", ""), id); st["state"] != "live" {
		t.Errorf("after discarding, state = %v, want live", st)
	}

	detail := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	if got := decode(t, detail.Body); got["Name"] != "Block USB" || got["CurrentVersion"] != float64(1) {
		t.Errorf("after discard the policy is %v v%v, want Block USB v1", got["Name"], got["CurrentVersion"])
	}

	// The draft's versions are kept, marked discarded.
	rec = f.do(t, http.MethodGet, "/api/v1/policies/"+id+"/versions", "token-a")
	versions := decode(t, rec.Body)["versions"].([]any)
	if len(versions) != 3 {
		t.Fatalf("versions = %d, want all 3 kept", len(versions))
	}
	for _, raw := range versions {
		v := raw.(map[string]any)
		want := v["version"] != float64(1)
		if (v["discarded"] == true) != want {
			t.Errorf("v%v discarded = %v, want %v", v["version"], v["discarded"], want)
		}
	}

	// The next save allocates past the discarded numbers.
	f.updatePolicy(t, id, "Block USB again", "block")
	detail = f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	if got := decode(t, detail.Body); got["CurrentVersion"] != float64(4) {
		t.Errorf("next version = %v, want 4 (never reuse 2 or 3)", got["CurrentVersion"])
	}

	if entries := f.auditActions(t, f.tenantA.ID, "policy.discard_draft"); len(entries) != 1 {
		t.Errorf("discard audit rows = %d, want 1", len(entries))
	}
}

// Low 2: a version a device group's bundle already runs is published, not a
// draft. Discarding goes back to it, not to the older tenant-wide version,
// so the group's next publish does not roll its devices back.
func TestDiscardingADraftKeepsAVersionAGroupRuns(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block USB", true)
	// Tenant-wide bundle: v1. The group's bundle: v2. The draft: v3.
	f.publish(t, map[string]any{})
	group := createGroup(t, f, "token-a", "branch-laptops")
	f.updatePolicy(t, id, "Block USB v2", "block")
	f.publish(t, map[string]any{"device_group_id": group["ID"].(string), "note": "branch first"})
	f.updatePolicy(t, id, "Block USB v3", "block")

	rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("discard = %d %s", rec.Code, rec.Body)
	}
	if res := decode(t, rec.Body); res["from"] != float64(3) || res["to"] != float64(2) {
		t.Errorf("discard = %v, want from 3 to 2 (the group's version)", res)
	}
	detail := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
	if got := decode(t, detail.Body); got["Name"] != "Block USB v2" || got["CurrentVersion"] != float64(2) {
		t.Errorf("after discard the policy is %v v%v, want Block USB v2 v2", got["Name"], got["CurrentVersion"])
	}
}

func TestDiscardingANeverPublishedPolicyPointsAtDelete(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Never shipped", true)
	rec := f.postJSON(t, "/api/v1/policies/"+id+"/discard-draft", "token-a", nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("discard of an unpublished policy = %d %s, want 409", rec.Code, rec.Body)
	}
}

func TestTemplateProvenanceAndFrameworks(t *testing.T) {
	f := newFixture(t)
	create := func(token, template string) int {
		rec := f.postJSON(t, "/api/v1/policies", token, map[string]any{
			"name": "From " + template, "enabled": false, "template_id": template,
			"document": map[string]any{"match": map[string]any{"channel": []string{"usb"}},
				"action": map[string]any{"verdict": "log"}},
		})
		return rec.Code
	}
	if code := create("token-a", "dpdp_block_aadhaar"); code != http.StatusCreated {
		t.Fatalf("create from template = %d", code)
	}
	if code := create("token-a", "no_such_template"); code != http.StatusBadRequest {
		t.Errorf("unknown template = %d, want 400", code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/policy-templates/in-use", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("in-use = %d", rec.Code)
	}
	uses := decode(t, rec.Body)["uses"].([]any)
	if len(uses) != 1 || uses[0].(map[string]any)["template_id"] != "dpdp_block_aadhaar" {
		t.Errorf("uses = %v", uses)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/policy-templates/in-use", "token-b")
	if uses := decode(t, rec.Body)["uses"].([]any); len(uses) != 0 {
		t.Errorf("tenant B sees A's template uses: %v", uses)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/policy-templates", "token-a")
	body := decode(t, rec.Body)
	fws := body["frameworks"].([]any)
	ids := []string{}
	for _, raw := range fws {
		fw := raw.(map[string]any)
		ids = append(ids, fw["id"].(string))
		if fw["citation"] == "" || fw["count"].(float64) < 1 {
			t.Errorf("framework %v has no citation or count", fw)
		}
	}
	if !slices.Contains(ids, "dpdp") || !slices.Contains(ids, "pci_dss") {
		t.Errorf("frameworks = %v, want at least dpdp and pci_dss", ids)
	}
	for _, raw := range body["packs"].([]any) {
		for _, tr := range raw.(map[string]any)["templates"].([]any) {
			tpl := tr.(map[string]any)
			if tpl["id"] == "dpdp_block_aadhaar" {
				fw, _ := tpl["frameworks"].([]any)
				if !slices.Contains(fw, any("dpdp")) {
					t.Errorf("Aadhaar template frameworks = %v, want dpdp", fw)
				}
			}
		}
	}
}

func TestADirectoryGroupScopesAPolicyAndExpandsAtPublish(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	member, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "anita@alpha.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := f.env.DB.CreateSCIMGroup(ctx, store.SCIMGroup{TenantID: f.tenantA.ID, DisplayName: "Finance", Members: []uuid.UUID{member.ID}})
	if err != nil {
		t.Fatal(err)
	}

	doc := func(subject map[string]any) map[string]any {
		return map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"usb"}},
				map[string]any{"subject": subject},
			}},
			"action": map[string]any{"verdict": "block"},
		}
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Finance USB", "enabled": true, "document": doc(map[string]any{"groups": []string{g.ID.String()}}),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("group-scoped policy = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Ghost group", "enabled": true, "document": doc(map[string]any{"groups": []string{uuid.NewString()}}),
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown group = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-b", map[string]any{
		"name": "Other tenant's group", "enabled": true, "document": doc(map[string]any{"groups": []string{g.ID.String()}}),
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("tenant B naming A's group = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Departments", "enabled": true, "document": doc(map[string]any{"departments": []string{"Finance"}}),
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("departments = %d, want 400 (no source)", rec.Code)
	}

	pub := f.publish(t, map[string]any{})
	b, err := f.env.DB.BundleByVersion(ctx, f.tenantA.ID, int64(pub["version"].(float64)))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonContains(b.Manifest, "anita@alpha.example") {
		t.Errorf("the published rule does not name the group's member")
	}
	if jsonContains(b.Manifest, g.ID.String()) {
		t.Errorf("the published rule still carries the group reference")
	}

	rec = f.do(t, http.MethodGet, "/api/v1/directory-groups", "token-a-auditor")
	groups := decode(t, rec.Body)["groups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["members"] != float64(1) {
		t.Errorf("directory groups = %v", groups)
	}
	// H4: no device has reported anita as its user yet, so the editor is
	// told the rule cannot be enforced for her...
	if groups[0].(map[string]any)["unmatched"] != float64(1) {
		t.Errorf("unmatched before any device = %v, want 1", groups[0])
	}
	// ...a device reporting someone else changes nothing...
	dev, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: f.tenantA.ID, MachineID: "DIR-1", Hostname: "fin-1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	// The workspace verified alpha.example; ALPHA is mapped to it part-way
	// through, which is what lets her Windows sign-in count (NEW-H2).
	domains, err := f.env.DB.IdentityDomains(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx, `
		insert into tenant_domains (id, tenant_id, domain, token, verified_at)
		values ($1, $2, 'alpha.example', 'tok-0123456789abcdef', now())`, uuid.New(), f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	// A verified domain is one workspace's only, across the package's tests.
	t.Cleanup(func() {
		_, _ = f.env.AdminConn(t).Exec(context.Background(), `delete from tenant_domains where tenant_id = $1 and domain = 'alpha.example'`, f.tenantA.ID)
	})
	for _, c := range []struct {
		user      string
		mapALPHA  bool
		unmatched float64
	}{
		{`ALPHA\ravi`, false, 1},
		{"anita@other.example", false, 1},
		// Unmapped, her Windows sign-in is not her; a bare login never is.
		{`ALPHA\Anita`, false, 1},
		{"anita", false, 1},
		{"anita", true, 1},
		{`LAPTOP-7\anita`, true, 1},
		// ...mapped, DOMAIN\name matches, and so does her address.
		{`ALPHA\Anita`, true, 0},
		{` alpha\ANITA `, true, 0},
		{"Anita@Alpha.Example", false, 0},
	} {
		if c.mapALPHA {
			if _, err := f.env.AdminConn(t).Exec(ctx, `
				update tenant_domains set netbios_name = 'ALPHA' where tenant_id = $1 and domain = 'alpha.example'`, f.tenantA.ID); err != nil {
				t.Fatal(err)
			}
		} else if _, err := f.env.AdminConn(t).Exec(ctx, `
			update tenant_domains set netbios_name = null where tenant_id = $1`, f.tenantA.ID); err != nil {
			t.Fatal(err)
		}
		if domains, err = f.env.DB.IdentityDomains(ctx, f.tenantA.ID); err != nil {
			t.Fatal(err)
		}
		if err := f.env.DB.UpsertDeviceFacts(ctx, f.tenantA.ID, dev.ID, store.DeviceFactsIn{PrimaryUser: c.user}, time.Now()); err != nil {
			t.Fatal(err)
		}
		rec = f.do(t, http.MethodGet, "/api/v1/directory-groups", "token-a-auditor")
		got := decode(t, rec.Body)["groups"].([]any)[0].(map[string]any)["unmatched"]
		if got != c.unmatched {
			t.Errorf("device user %q (ALPHA mapped %v): unmatched = %v, want %v", c.user, c.mapALPHA, got, c.unmatched)
		}
		if want := c.unmatched == 0; policy.IdentityMatches("anita@alpha.example", c.user, domains) != want {
			t.Errorf("the SQL and policy.IdentityMatches disagree on %q (ALPHA mapped %v)", c.user, c.mapALPHA)
		}
	}
	rec = f.do(t, http.MethodGet, "/api/v1/directory-groups", "token-b")
	if groups := decode(t, rec.Body)["groups"].([]any); len(groups) != 0 {
		t.Errorf("tenant B sees A's groups: %v", groups)
	}
}

func jsonContains(raw []byte, s string) bool {
	return strings.Contains(string(raw), s)
}

func TestMessageTranslationsAndPolicyLinkAreChecked(t *testing.T) {
	f := newFixture(t)
	post := func(action map[string]any) int {
		action["verdict"] = "block"
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name": "Msg " + uuid.NewString()[:6], "enabled": false,
			"document": map[string]any{"match": map[string]any{"channel": []string{"usb"}}, "action": action},
		})
		return rec.Code
	}
	if code := post(map[string]any{"message": "Stopped.", "translations": map[string]string{"hi": "रोका गया।"},
		"policy_link": "https://acme.example/data-handling"}); code != http.StatusCreated {
		t.Errorf("valid extras = %d", code)
	}
	for name, action := range map[string]map[string]any{
		"bad tag":      {"translations": map[string]string{"Hindi!": "x"}},
		"english":      {"translations": map[string]string{"en": "x"}},
		"empty text":   {"translations": map[string]string{"hi": "  "}},
		"http link":    {"policy_link": "http://acme.example/x"},
		"script link":  {"policy_link": "javascript:alert(1)"},
		"no host link": {"policy_link": "https://"},
	} {
		if code := post(action); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
}

func TestRingGatesAreGatedAuditedAndScoped(t *testing.T) {
	f := newFixture(t)
	day := 86400
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/gates/0", "token-a-analyst",
		map[string]any{"mode": "manual"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d, want 403", rec.Code)
	}
	for name, c := range map[string]struct {
		path string
		body map[string]any
	}{
		"general has no gate": {"/api/v1/rollouts/gates/4", map[string]any{"mode": "manual"}},
		"bad mode":            {"/api/v1/rollouts/gates/0", map[string]any{"mode": "sometimes"}},
		"shorter soak":        {"/api/v1/rollouts/gates/0", map[string]any{"mode": "auto", "soak_seconds": 60}},
	} {
		if rec := f.sendJSON(t, http.MethodPut, c.path, "token-a", c.body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, rec.Code)
		}
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/gates/0", "token-a",
		map[string]any{"mode": "auto", "soak_seconds": day})
	if rec.Code != http.StatusOK {
		t.Fatalf("set gate = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/rollouts/gates/3", "token-a",
		map[string]any{"mode": "manual"}); rec.Code != http.StatusOK {
		t.Fatalf("set gate 3 = %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/rollouts/gates", "token-a-auditor")
	gates := decode(t, rec.Body)["gates"].([]any)
	if len(gates) != 4 {
		t.Fatalf("gates = %d, want 4 (after pilot, canary, early, broad)", len(gates))
	}
	g0, g3 := gates[0].(map[string]any), gates[3].(map[string]any)
	if g0["soak_seconds"] != float64(day) || g0["mode"] != "auto" || g3["mode"] != "manual" || g3["next_name"] != "general" {
		t.Errorf("gates = %v / %v", g0, g3)
	}
	if entries := f.auditActions(t, f.tenantA.ID, "rollout.gate"); len(entries) != 2 {
		t.Errorf("gate audit rows = %d, want 2", len(entries))
	}
	rec = f.do(t, http.MethodGet, "/api/v1/rollouts/gates", "token-b")
	for _, raw := range decode(t, rec.Body)["gates"].([]any) {
		if raw.(map[string]any)["set"] == true {
			t.Errorf("tenant B sees A's gate: %v", raw)
		}
	}
}

// TestRolloutHistoryRecordsEveryMoveWithItsActor: a publish and a promote by
// hand both appear, with who made them and the device count.
func TestRolloutHistoryRecordsEveryMoveWithItsActor(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	rolling := f.rollingRollouts(t)
	if len(rolling) != 1 {
		t.Fatalf("rolling = %v", rolling)
	}
	id := rolling[0]["id"].(string)
	// The reason given for a promote by hand is on its history row (0278),
	// as on its audit row.
	if rec := f.postJSON(t, "/api/v1/rollouts/"+id+"/promote", "token-a", map[string]any{"reason": "Pilot clean for a day"}); rec.Code != http.StatusOK {
		t.Fatalf("promote = %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/rollouts/history?limit=10", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("history = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	moves := body["moves"].([]any)
	if body["total"] != float64(2) || len(moves) != 2 {
		t.Fatalf("moves = %v", body)
	}
	promote, publish := moves[0].(map[string]any), moves[1].(map[string]any)
	if promote["kind"] != "promote" || promote["to_ring_name"] != "canary" || promote["actor_email"] != "admin@alpha.example" ||
		promote["automatic"] != false || promote["latest"] != true || promote["rollout_status"] != "rolling" ||
		promote["note"] != "Pilot clean for a day" {
		t.Errorf("promote move = %v", promote)
	}
	if publish["kind"] != "publish" || publish["to_ring_name"] != "pilot" || publish["actor_email"] != "admin@alpha.example" ||
		publish["latest"] != false {
		t.Errorf("publish move = %v", publish)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/rollouts/history", "token-b")
	if got := decode(t, rec.Body); got["total"] != float64(0) {
		t.Errorf("tenant B sees A's moves: %v", got)
	}

	// Per-device detail: every role; another tenant gets 404.
	rec = f.do(t, http.MethodGet, "/api/v1/rollouts/"+id+"/devices", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("devices = %d %s", rec.Code, rec.Body)
	}
	dev := decode(t, rec.Body)
	if rings := dev["rings"].([]any); len(rings) != 5 {
		t.Errorf("rings = %d, want 5", len(rings))
	}
	if devices := dev["devices"].([]any); len(devices) != 1 {
		t.Errorf("devices = %v, want tenant A's one", devices)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/rollouts/"+id+"/devices", "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reading A's rollout = %d, want 404", rec.Code)
	}
}
