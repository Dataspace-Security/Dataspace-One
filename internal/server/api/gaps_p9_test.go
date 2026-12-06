package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The gaps-p9 endpoints (GC4, GC7, GC8, GC9, GC11 and GC12 in the mockup
// gap register): role gates, tenant isolation and the audit row each write
// leaves.

// p9Fixture is the default fixture with sign-up on and a tenant-A owner,
// "token-a-owner".
func p9Fixture(t *testing.T) (*fixture, uuid.UUID) {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.SelfServeSignup = true
		verifier = o.Auth.(stubVerifier)
	})
	owner, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f, owner.ID
}

func TestBreakGlassReviewAndChangeCounts(t *testing.T) {
	f, _ := p9Fixture(t)

	rec := bgActivate(t, f, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)
	review := func(token, note string) *httptest.ResponseRecorder {
		return f.sendJSON(t, http.MethodPost, "/api/v1/break-glass/"+id+"/review", token, map[string]any{"note": note})
	}

	// While it is live there is nothing to review yet.
	if rec := review("token-a", "checked the change log"); rec.Code != http.StatusConflict {
		t.Fatalf("review of a live grant = %d %s", rec.Code, rec.Body)
	}

	// A step-up confirmation stamped with the grant is not a change.
	if _, err := f.env.DB.AppendAudit(t.Context(), store.AuditEntry{
		TenantID: f.tenantA.ID, Action: "stepup.authorise", TargetType: "action", TargetID: "policy.update",
		Detail: json.RawMessage(`{"elevation_grant":"` + id + `"}`),
	}); err != nil {
		t.Fatal(err)
	}
	// Two changes made under the grant, as auditOn stamps them.
	for i := 0; i < 2; i++ {
		if _, err := f.env.DB.AppendAudit(t.Context(), store.AuditEntry{
			TenantID: f.tenantA.ID, Action: "policy.update", TargetType: "policy", TargetID: "p1",
			Detail: json.RawMessage(`{"elevation_grant":"` + id + `"}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/break-glass/"+id+"/revoke", "token-a-analyst",
		map[string]any{"why": "done"}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}

	// Analysts and auditors do not review; nor does another tenant.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := review(token, "looks fine to me"); rec.Code != http.StatusForbidden {
			t.Errorf("%s review = %d", token, rec.Code)
		}
	}
	if rec := review("token-b", "looks fine to me"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B review = %d", rec.Code)
	}
	if rec := review("token-a", "   "); rec.Code != http.StatusBadRequest {
		t.Errorf("empty note = %d", rec.Code)
	}

	before := f.countAudit(t, "break_glass.review")
	if rec := review("token-a", "Checked both policy edits; expected."); rec.Code != http.StatusOK {
		t.Fatalf("admin review = %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "break_glass.review") - before; got != 1 {
		t.Errorf("review audit rows = %d, want 1", got)
	}
	if rec := review("token-a-owner", "a second opinion"); rec.Code != http.StatusConflict {
		t.Errorf("second review = %d", rec.Code)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/break-glass/activity", "token-a")
	body := decode(t, rec.Body)
	if body["ended"] != 1.0 || body["reviewed"] != 1.0 {
		t.Errorf("counts = %v", body)
	}
	act := body["activity"].([]any)[0].(map[string]any)
	if act["changes"] != 2.0 || act["review"] == nil {
		t.Errorf("activity = %v", act)
	}
	// The holder sees their own grant's activity; tenant B sees none.
	if rec := f.do(t, http.MethodGet, "/api/v1/break-glass/activity", "token-a-analyst"); len(decode(t, rec.Body)["activity"].([]any)) != 1 {
		t.Errorf("holder activity = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/break-glass/activity", "token-b"); len(decode(t, rec.Body)["activity"].([]any)) != 0 {
		t.Errorf("tenant B activity = %s", rec.Body)
	}
}

func TestResetOwnSecondFactorsIsRefusedHere(t *testing.T) {
	f, ownerID := p9Fixture(t)
	admin := f.userIn(t, "admin@alpha.example")
	if rec := f.do(t, http.MethodDelete, "/api/v1/users/"+admin.ID.String()+"/mfa", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("admin resetting their own factors = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/users/"+ownerID.String()+"/mfa", "token-a-owner"); rec.Code != http.StatusBadRequest {
		t.Errorf("owner resetting their own factors = %d %s", rec.Code, rec.Body)
	}
	if n := f.countAudit(t, "mfa.reset"); n != 0 {
		t.Errorf("a refused reset left %d audit rows", n)
	}
}

func TestAPIKeyUsageIsCountedPerKey(t *testing.T) {
	f, _ := p9Fixture(t)
	token, keyID := f.createAPIKey(t, "token-a", "siem-export", []string{"events:read"}, 90)

	call := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "Splunk HEC forwarder/1.0")
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := call("/api/v1/events"); code != http.StatusOK {
		t.Fatalf("events with the key = %d", code)
	}
	call("/api/v1/events")
	if code := call("/api/v1/devices"); code != http.StatusForbidden {
		t.Fatalf("out-of-scope call = %d, want 403", code)
	}

	var body map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec := f.do(t, http.MethodGet, "/api/v1/api-keys/usage?range=24h", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("usage = %d %s", rec.Code, rec.Body)
		}
		body = decode(t, rec.Body)
		if body["total"] == 3.0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if body["total"] != 3.0 || body["ok"] != 2.0 || body["client_errors"] != 1.0 || body["month_calls"] != 3.0 {
		t.Fatalf("usage = %v", body)
	}
	k := body["keys"].([]any)[0].(map[string]any)
	if k["key_id"] != keyID || k["name"] != "siem-export" || k["share"] != 100.0 || k["last_client"] != "Splunk HEC forwarder/1.0" {
		t.Errorf("key usage = %v", k)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/api-keys/usage", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst usage = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/api-keys/usage", "token-b"); decode(t, rec.Body)["total"] != 0.0 {
		t.Errorf("tenant B sees tenant A's calls: %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/api-keys/usage?range=1y", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad range = %d", rec.Code)
	}
}

func TestWorkspaceProfileIsTheOwnersAndAudited(t *testing.T) {
	f, _ := p9Fixture(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/workspace/profile", "token-a-auditor"); rec.Code != http.StatusOK ||
		decode(t, rec.Body)["slug"] != f.tenantA.Slug {
		t.Errorf("auditor profile read = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/workspace/profile", "token-a", map[string]any{"name": "X"}); rec.Code != http.StatusForbidden {
		t.Errorf("admin profile write = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/workspace/profile", "token-a-owner", map[string]any{"name": " "}); rec.Code != http.StatusBadRequest {
		t.Errorf("blank name = %d", rec.Code)
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/workspace/profile", "token-a-owner",
		map[string]any{"name": "Alpha Sandbox", "test_data": true})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["test_data"] != true {
		t.Fatalf("owner profile write = %d %s", rec.Code, rec.Body)
	}
	if d := f.lastAuditDetail(t, "tenant.profile_update"); d["after"].(map[string]any)["name"] != "Alpha Sandbox" {
		t.Errorf("audit = %v", d)
	}
	// The workspace list carries the label; tenant B's own row is untouched.
	rec = f.do(t, http.MethodGet, "/api/v1/workspaces", "token-a")
	rows := decode(t, rec.Body)["workspaces"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["test_data"] != true {
		t.Errorf("workspaces = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/workspace/profile", "token-b"); decode(t, rec.Body)["test_data"] != false {
		t.Errorf("tenant B profile = %s", rec.Body)
	}
}

func TestCreateWorkspaceFromTheConsoleCopiesPoliciesAsDrafts(t *testing.T) {
	f, _ := p9Fixture(t)
	f.policy(t, "Block Aadhaar to USB", true)
	slug := freshSlug()
	create := map[string]any{"org_name": "Alpha Sandbox", "slug": slug, "region": "ap-south-1",
		"copy_policies": true, "test_data": true}

	// The email must be one the person has proven.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/workspaces", "token-a", create); rec.Code != http.StatusForbidden {
		t.Fatalf("unverified create = %d %s", rec.Code, rec.Body)
	}
	f.verifyEmail(t, "admin@alpha.example")
	f.verifyEmail(t, "analyst@alpha.example")
	// Copying policies out is for those who may change them here.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/workspaces", "token-a-analyst", create); rec.Code != http.StatusForbidden {
		t.Errorf("analyst copy = %d %s", rec.Code, rec.Body)
	}
	// The sign-up's own checks apply.
	bad := map[string]any{"org_name": "X", "slug": slug, "region": "mars-1"}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/workspaces", "token-a", bad); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown region = %d", rec.Code)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/workspaces", "token-a", create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	signupID, _ := decode(t, rec.Body)["signup_id"].(string)
	sent, ok := f.mailer.last()
	if !ok || sent.To != "admin@alpha.example" {
		t.Fatalf("code mail = %+v", sent)
	}
	rec = f.otpPost(t, "/api/v1/signup/verify", map[string]any{"signup_id": signupID, "code": extractCode(t, sent.Body)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body)
	}
	newTenant := uuid.MustParse(decode(t, rec.Body)["tenant_id"].(string))

	pols, err := f.env.DB.ListPolicies(t.Context(), newTenant)
	if err != nil || len(pols) != 1 || pols[0].Name != "Block Aadhaar to USB" || pols[0].Enabled || pols[0].CurrentVersion != 1 {
		t.Fatalf("copied policies = %+v, %v", pols, err)
	}
	// Nothing was published: no bundle exists in the new workspace.
	var bundles, outRows int
	var testData bool
	conn := f.env.AdminConn(t)
	if err := conn.QueryRow(t.Context(), `select count(*) from policy_bundles where tenant_id = $1`, newTenant).Scan(&bundles); err != nil {
		t.Fatal(err)
	}
	if bundles != 0 {
		t.Errorf("the copy published %d bundles", bundles)
	}
	if err := conn.QueryRow(t.Context(), `select test_data from tenants where id = $1`, newTenant).Scan(&testData); err != nil || !testData {
		t.Errorf("test_data = %v, %v", testData, err)
	}
	if err := conn.QueryRow(t.Context(),
		`select count(*) from audit_log where tenant_id = $1 and action = 'policy.copy_out'`, f.tenantA.ID).Scan(&outRows); err != nil || outRows != 1 {
		t.Errorf("source copy_out audit rows = %d, %v", outRows, err)
	}
}

func TestSIEMDeliverySeriesAndTestAll(t *testing.T) {
	f, _ := p9Fixture(t)
	ctx := t.Context()
	dest, err := f.env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: f.tenantA.ID, Name: "splunk-main", Kind: "webhook", URL: "https://siem.example/hook", MinRisk: 0, Enabled: false,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st := store.SIEMBatchTiming(now, []time.Time{now.Add(-10 * time.Second), now.Add(-12 * time.Minute)})
	if st.Delayed != 1 || st.LagMaxSeconds < 700 {
		t.Fatalf("timing = %+v", st)
	}
	const holder = "delivery-series-test"
	if ok, _, _, err := f.env.DB.LeaseSIEMDestination(ctx, f.tenantA.ID, dest.ID, holder, time.Minute); err != nil || !ok {
		t.Fatalf("lease: ok=%v err=%v", ok, err)
	}
	if err := f.env.DB.AdvanceSIEMCursor(ctx, f.tenantA.ID, dest.ID, now, uuid.New(), 2, holder, st); err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/siem/delivery?days=7", "token-a-auditor")
	hours := decode(t, rec.Body)["hours"].([]any)
	if rec.Code != http.StatusOK || len(hours) != 1 || hours[0].(map[string]any)["sent"] != 2.0 || hours[0].(map[string]any)["delayed"] != 1.0 {
		t.Fatalf("delivery = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/siem/delivery", "token-b"); len(decode(t, rec.Body)["hours"].([]any)) != 0 {
		t.Errorf("tenant B delivery = %s", rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/siem/delivery?days=99", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("days=99 = %d", rec.Code)
	}
	// Test-all is an admin's, and skips switched-off destinations.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/siem/test-all", "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst test-all = %d", rec.Code)
	}
}

func TestTicketingOptionsRolesAndAudit(t *testing.T) {
	f, _ := p9Fixture(t)
	if _, err := f.env.DB.PutTicketingDestination(t.Context(), store.TicketingDestination{
		TenantID: f.tenantA.ID, Name: "hook", URL: "https://tickets.example/hook", Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	put := func(token string, body map[string]any) *httptest.ResponseRecorder {
		return f.sendJSON(t, http.MethodPut, "/api/v1/ticketing/hook/options", token, body)
	}
	if rec := put("token-a", map[string]any{"close_on_resolve": true}); rec.Code != http.StatusBadRequest {
		t.Errorf("close-on-resolve on a webhook = %d", rec.Code)
	}
	if rec := put("token-a", map[string]any{"include_real_name": true}); rec.Code != http.StatusForbidden {
		t.Errorf("admin real names on = %d", rec.Code)
	}
	if rec := put("token-a-analyst", map[string]any{"include_real_name": false}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst options = %d", rec.Code)
	}
	if rec := put("token-b", map[string]any{"include_real_name": false}); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B options = %d", rec.Code)
	}
	rec := put("token-a-owner", map[string]any{"include_real_name": true})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["include_real_name"] != true {
		t.Fatalf("owner real names on = %d %s", rec.Code, rec.Body)
	}
	if n := f.countAudit(t, "ticketing.options"); n != 1 {
		t.Errorf("options audit rows = %d", n)
	}
	// Off again is the safe direction: an admin may.
	if rec := put("token-a", map[string]any{"include_real_name": false}); rec.Code != http.StatusOK {
		t.Errorf("admin real names off = %d", rec.Code)
	}
	// A re-save of the destination keeps the switches.
	rec = f.do(t, http.MethodGet, "/api/v1/ticketing", "token-a")
	if !strings.Contains(rec.Body.String(), `"close_on_resolve":false`) {
		t.Errorf("list = %s", rec.Body)
	}
}

func TestPlaybookDeviceGroupAndSLAConditionsAreValidated(t *testing.T) {
	f, _ := p9Fixture(t)
	steps := []map[string]any{{"type": "tag", "tag": "finance"}}
	rec := f.postJSON(t, "/api/v1/playbooks", "token-a", map[string]any{
		"name": "SLA", "triggers": []string{"opened"}, "sla_breached": true, "steps": steps,
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("SLA condition without the escalated trigger = %d", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/playbooks", "token-a", map[string]any{
		"name": "Groups", "triggers": []string{"opened"}, "device_group_ids": []string{uuid.NewString()}, "steps": steps,
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown device group = %d", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/playbooks", "token-a", map[string]any{
		"name": "Overdue", "triggers": []string{"escalated"}, "sla_breached": true, "steps": steps,
	})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["sla_breached"] != true {
		t.Fatalf("SLA playbook = %d %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, f.do(t, http.MethodGet, "/api/v1/playbooks", "token-a").Body)["playbooks"].([]any)[0].(map[string]any)["id"].(string)
	// An update that leaves the condition out keeps it.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/playbooks/"+id, "token-a", map[string]any{
		"name": "Overdue", "triggers": []string{"escalated"}, "enabled": false, "steps": steps,
	})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["sla_breached"] != true {
		t.Errorf("update without the condition = %d %s", rec.Code, rec.Body)
	}
}
