package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/ldapauth/ldaptest"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// The platform gaps closed together (PRD 15, 16, 20): LDAP sign-in with MFA
// and lockout on top, the sign-in history, just-in-time access through
// approvals, tenant structure as list filters, quotas, tenant branding,
// OAuth client credentials, event streaming and integration health.

// extraVerifier adds bearer tokens a test mints after the fixture exists
// (the owner's), in front of the fixture's own.
type extraVerifier struct {
	base  api.TokenVerifier
	extra map[string]tenancy.Principal
}

func (v extraVerifier) Verify(ctx context.Context, token string) (tenancy.Principal, error) {
	if p, ok := v.extra[token]; ok {
		return p, nil
	}
	return v.base.Verify(ctx, token)
}

// platFixture is the standard fixture with an owner token, the private
// reach policy (the fake directory and the push receiver are on loopback),
// a platform token, and a push client that trusts the test receiver.
func platFixture(t *testing.T, push *http.Client) *fixture {
	t.Helper()
	extra := map[string]tenancy.Principal{}
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Auth = extraVerifier{base: o.Auth, extra: extra}
		o.SIEMReach = siem.ReachPrivate
		o.PlatformAdminToken = "platform-secret-for-tests"
		o.StreamHTTPClient = push
	})
	owner := f.addOwner(t)
	extra["token-a-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	return f
}

// fromIP sends a JSON request from a named source address, so a test's
// attempt budgets are its own.
func (f *fixture) fromIP(t *testing.T, method, path, token, ip string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", ip)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func sessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			return c
		}
	}
	return nil
}

func TestLDAPSignInVerifiesWithTheDirectoryAndKeepsMFAAndLockout(t *testing.T) {
	asha := ldaptest.Person{
		DN:  "CN=Asha Rao,OU=Finance,DC=corp,DC=example",
		UPN: "asha@alpha.example", SAM: "arao", Mail: "asha@alpha.example",
		Name: "Asha Rao", Department: "Finance", Password: "correct horse battery",
		MemberOf: []string{"CN=DLP Analysts,OU=Groups,DC=corp,DC=example"},
	}
	dir := ldaptest.Start(t, asha)
	f := platFixture(t, nil)
	const ip = "198.51.100.21"
	cfg := map[string]any{
		"enabled": true, "url": dir.URL, "ca_pem": dir.CAPEM, "bind_dn": dir.ServiceDN,
		"bind_password": dir.ServicePassword, "base_dn": "DC=corp,DC=example",
		"group_roles": map[string]string{"DLP Analysts": "analyst"}, "default_role": "auditor",
		"provision_users": true,
	}

	// Clear text is refused; only the owner configures it.
	bad := map[string]any{}
	for k, v := range cfg {
		bad[k] = v
	}
	bad["url"] = "ldap://dc.corp.example:389"
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/identity/ldap", "token-a-owner", bad); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "StartTLS") {
		t.Fatalf("ldap:// without StartTLS = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/identity/ldap", "token-a", cfg); rec.Code != http.StatusForbidden {
		t.Fatalf("admin PUT = %d, want 403 (owner only)", rec.Code)
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/identity/ldap", "token-a-owner", cfg)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner PUT = %d %s", rec.Code, rec.Body)
	}
	got := f.do(t, http.MethodGet, "/api/v1/identity/ldap", "token-a")
	if got.Code != http.StatusOK || strings.Contains(got.Body.String(), dir.ServicePassword) ||
		!strings.Contains(got.Body.String(), `"has_password":true`) {
		t.Fatalf("GET = %d %s (the bind password must never come back)", got.Code, got.Body)
	}
	if rec := f.postJSON(t, "/api/v1/identity/ldap/test", "token-a-owner", map[string]any{}); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("test connection = %s", rec.Body)
	}
	// The sign-in page learns to offer it.
	if body := f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "").Body.String(); !strings.Contains(body, `"ldap":true`) {
		t.Errorf("auth methods = %s", body)
	}

	login := func(user, pw string) *httptest.ResponseRecorder {
		return f.fromIP(t, http.MethodPost, "/api/v1/auth/ldap/login", "", ip,
			map[string]string{"workspace": f.tenantA.Slug, "username": user, "password": pw})
	}
	if rec := login("arao", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d %s", rec.Code, rec.Body)
	}
	if rec := login("nobody", "correct horse battery"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown person = %d %s", rec.Code, rec.Body)
	}

	// First sign-in by sAMAccountName: provisioned at the mapped role, with
	// the directory's department.
	rec = login("arao", "correct horse battery")
	if rec.Code != http.StatusCreated || sessionCookie(rec) == nil {
		t.Fatalf("sign-in = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["role"] != "analyst" || body["auth_method"] != "ldap" {
		t.Errorf("signed in as %v", body)
	}
	user, err := f.env.DB.UserByEmail(context.Background(), f.tenantA.ID, "asha@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	units := decode(t, f.do(t, http.MethodGet, "/api/v1/org-units?kind=department", "token-a").Body)
	people, _ := units["people"].(map[string]any)
	if list, _ := units["units"].([]any); len(list) != 1 || list[0].(map[string]any)["name"] != "Finance" ||
		people[user.ID.String()] == nil {
		t.Errorf("department from the directory: units %v people %v", units["units"], people)
	}

	// MFA still applies on top: with the workspace requiring it, the LDAP
	// session reaches nothing until a second factor is proven.
	settings := store.DefaultIdentitySettings()
	settings.MFARequired = "all"
	if err := f.env.DB.PutIdentitySettings(context.Background(), f.tenantA.ID, user.ID, settings); err != nil {
		t.Fatal(err)
	}
	rec = login("asha@alpha.example", "correct horse battery")
	if rec.Code != http.StatusCreated {
		t.Fatalf("second sign-in = %d %s", rec.Code, rec.Body)
	}
	gated := f.idReq(t, http.MethodGet, "/api/v1/devices", sessionCookie(rec), nil, nil)
	if gated.Code != http.StatusForbidden || errorCode(t, gated) != "mfa_required" {
		t.Fatalf("LDAP session before MFA = %d %s, want 403 mfa_required", gated.Code, gated.Body)
	}

	// Lockout: wrong passwords count against the console account whichever
	// name is typed, and a locked account is refused even with the right one.
	for i := 0; i < 5; i++ {
		if rec := login("arao", "still wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d = %d", i, rec.Code)
		}
	}
	if rec := login("asha@alpha.example", "correct horse battery"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked account with the right password = %d %s", rec.Code, rec.Body)
	}

	// The history: every attempt, with method, address, result.
	hist := decode(t, f.do(t, http.MethodGet, "/api/v1/signins?user_id="+user.ID.String(), "token-a").Body)
	rows, _ := hist["signins"].([]any)
	results := map[string]int{}
	for _, r := range rows {
		row := r.(map[string]any)
		results[row["result"].(string)]++
		if row["method"] != "ldap" || row["ip"] != ip {
			t.Errorf("row = %v", row)
		}
	}
	// The first wrong password came before the account existed, so it is
	// in the workspace's history but not this person's; the fifth wrong
	// one locked the account and says so.
	if results["success"] != 2 || results["failure"] != 4 || results["locked"] != 2 {
		t.Errorf("history results = %v", results)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/signins", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst reads the workspace history = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/me/signins", "token-a-analyst"); rec.Code != http.StatusOK {
		t.Errorf("own history = %d", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "auth.ldap_login")); n != 2 {
		t.Errorf("auth.ldap_login audited %d times, want 2", n)
	}
	health := f.do(t, http.MethodGet, "/api/v1/integrations/health", "token-a").Body.String()
	if !strings.Contains(health, `"category":"LDAP sign-in"`) || !strings.Contains(health, `"state":"ok"`) {
		t.Errorf("integration health = %s", health)
	}
}

func TestJITAccessNeedsASecondPersonAndEnds(t *testing.T) {
	f := platFixture(t, nil)
	guarded := "/api/v1/privacy/monitoring-exclusions" // policy.publish
	tryPublish := func() int {
		return f.sendJSON(t, http.MethodPut, guarded, "token-a-analyst", map[string]any{"paths": []string{"Personal"}}).Code
	}
	if c := tryPublish(); c != http.StatusForbidden {
		t.Fatalf("analyst before any grant = %d", c)
	}
	for name, body := range map[string]map[string]any{
		"a governance act": {"kind": "permission", "target": "rbac.manage", "minutes": 30, "reason": "need it for the audit"},
		"owner":            {"kind": "role", "target": "owner", "minutes": 30, "reason": "need it for the audit"},
		"own role":         {"kind": "role", "target": "analyst", "minutes": 30, "reason": "need it for the audit"},
		"too long":         {"kind": "permission", "target": "policy.publish", "minutes": 600, "reason": "need it for the audit"},
		"short reason":     {"kind": "permission", "target": "policy.publish", "minutes": 30, "reason": "pls"},
	} {
		if rec := f.postJSON(t, "/api/v1/jit/requests", "token-a-analyst", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := f.postJSON(t, "/api/v1/jit/requests", "token-a-auditor", map[string]any{
		"kind": "permission", "target": "policy.publish", "minutes": 30, "reason": "auditing the publish flow",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor request = %d", rec.Code)
	}

	rec := f.postJSON(t, "/api/v1/jit/requests", "token-a-analyst", map[string]any{
		"kind": "permission", "target": "policy.publish", "minutes": 30, "reason": "publishing the hotfix for INC-42",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	approval := decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)
	if c := tryPublish(); c != http.StatusForbidden {
		t.Fatalf("analyst while the request waits = %d", c)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/jit", "token-a-analyst").Body)
	if p, _ := list["pending"].([]any); len(p) != 1 {
		t.Errorf("pending = %v", list["pending"])
	}

	if rec := f.postJSON(t, "/api/v1/change-approvals/"+approval+"/approve", "token-a", map[string]any{"note": "ok for INC-42"}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if c := tryPublish(); c != http.StatusOK {
		t.Fatalf("analyst under the grant = %d", c)
	}
	list = decode(t, f.do(t, http.MethodGet, "/api/v1/jit?live=1", "token-a-analyst").Body)
	grants, _ := list["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("live grants = %v", list)
	}
	g := grants[0].(map[string]any)
	if rem, _ := g["remaining_seconds"].(float64); rem < 1700 || rem > 1800 {
		t.Errorf("remaining = %v", g["remaining_seconds"])
	}
	if len(f.auditActions(t, f.tenantA.ID, "jit.grant")) != 1 {
		t.Error("the grant was not audited")
	}

	// The holder ends it early.
	if rec := f.postJSON(t, "/api/v1/jit/grants/"+g["id"].(string)+"/revoke", "token-a-analyst", map[string]any{"reason": "done"}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if c := tryPublish(); c != http.StatusForbidden {
		t.Fatalf("analyst after revoking = %d", c)
	}

	// A second grant, approved, then run out: expiry is the clock's, and
	// the sweep writes the ended row.
	rec = f.postJSON(t, "/api/v1/jit/requests", "token-a-analyst", map[string]any{
		"kind": "role", "target": "admin", "minutes": 15, "reason": "rotating the SIEM credentials tonight",
	})
	approval = decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)
	if rec := f.postJSON(t, "/api/v1/change-approvals/"+approval+"/approve", "token-a", map[string]any{"note": "ok"}); rec.Code != http.StatusOK {
		t.Fatalf("approve role = %d %s", rec.Code, rec.Body)
	}
	if c := tryPublish(); c != http.StatusOK {
		t.Fatalf("analyst with an admin-role grant = %d", c)
	}
	if err := f.env.DB.InSystem(context.Background(), func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update jit_grants set starts_at = now() - interval '2 hours',
			expires_at = now() - interval '1 hour' where revoked_at is null`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if c := tryPublish(); c != http.StatusForbidden {
		t.Fatalf("analyst after expiry = %d", c)
	}
	f.server.JITExpiryPass(context.Background(), time.Now())
	if n := len(f.auditActions(t, f.tenantA.ID, "jit.expire")); n != 1 {
		t.Errorf("jit.expire audited %d times", n)
	}
}

func TestOrgStructureScopesTheDeviceAndIncidentLists(t *testing.T) {
	f := platFixture(t, nil)
	create := func(token string, body map[string]any) (int, map[string]any) {
		rec := f.postJSON(t, "/api/v1/org-units", token, body)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if c, _ := create("token-a-analyst", map[string]any{"kind": "location", "name": "Pune"}); c != http.StatusForbidden {
		t.Errorf("analyst create = %d", c)
	}
	_, bu := create("token-a", map[string]any{"kind": "business_unit", "name": "Retail Banking"})
	c, dept := create("token-a", map[string]any{"kind": "department", "name": "Finance", "parent_id": bu["id"]})
	if c != http.StatusCreated {
		t.Fatalf("department = %d %v", c, dept)
	}
	_, loc := create("token-a", map[string]any{"kind": "location", "name": "Mumbai", "code": "BOM"})
	_, other := create("token-a", map[string]any{"kind": "location", "name": "Delhi"})
	if c, _ := create("token-a", map[string]any{"kind": "location", "name": "mumbai"}); c != http.StatusConflict {
		t.Errorf("duplicate name = %d", c)
	}
	if c, _ := create("token-a", map[string]any{"kind": "location", "name": "Annex", "parent_id": bu["id"]}); c != http.StatusBadRequest {
		t.Errorf("a location under a business unit = %d", c)
	}

	devices, _ := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	dev := devices[0]
	// Wrong kind in a field is refused.
	if rec := f.postJSON(t, "/api/v1/org-units/assign-devices", "token-a", map[string]any{
		"device_ids": []string{dev.ID.String()}, "department_id": loc["id"],
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("a location as a department = %d", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/org-units/assign-devices", "token-a", map[string]any{
		"device_ids": []string{dev.ID.String()}, "business_unit_id": bu["id"], "department_id": dept["id"], "location_id": loc["id"],
	}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	count := func(path string) int {
		rec := f.do(t, http.MethodGet, path, "token-a-analyst")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		for _, k := range []string{"devices", "incidents"} {
			if l, ok := body[k].([]any); ok {
				return len(l)
			}
		}
		return 0
	}
	if n := count("/api/v1/devices?department_id=" + dept["id"].(string) + "&location_id=" + loc["id"].(string)); n != 1 {
		t.Errorf("devices in Finance, Mumbai = %d", n)
	}
	if n := count("/api/v1/devices?location_id=" + other["id"].(string)); n != 0 {
		t.Errorf("devices in Delhi = %d", n)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/devices?location_id=nope", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed filter = %d", rec.Code)
	}

	res, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
		EventID: "org-1", DeviceID: dev.ID, OccurredAt: time.Now(), Channel: "usb", Operation: "write",
		Verdict: "block", Label: "confidential", Matches: json.RawMessage(`{}`), CreateIncident: true,
	}, nil)
	if err != nil || res.IncidentID == nil {
		t.Fatalf("seed incident: %v %+v", err, res)
	}
	if n := count("/api/v1/incidents?business_unit_id=" + bu["id"].(string)); n != 1 {
		t.Errorf("incidents in Retail Banking = %d", n)
	}
	if n := count("/api/v1/incidents?location_id=" + other["id"].(string)); n != 0 {
		t.Errorf("incidents in Delhi = %d", n)
	}

	// Department from SCIM's enterprise extension.
	scimToken, _ := f.createAPIKey(t, "token-a", "okta-scim", []string{"scim"}, 30)
	req := httptest.NewRequest(http.MethodPost, "/scim/v2/Users", strings.NewReader(`{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "ravi@alpha.example", "active": true,
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Legal"}}`))
	req.Header.Set("Authorization", "Bearer "+scimToken)
	req.Header.Set("Content-Type", "application/scim+json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("scim create = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(f.do(t, http.MethodGet, "/api/v1/org-units?kind=department", "token-a").Body.String(), `"name":"Legal","code":"","source":"directory"`) {
		t.Error("SCIM's department did not become a directory department")
	}

	// Deleting a unit unassigns, never deletes.
	if rec := f.do(t, http.MethodDelete, "/api/v1/org-units/"+loc["id"].(string), "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}
	devices, _ = f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if devices[0].LocationID != nil || devices[0].DepartmentID == nil {
		t.Errorf("after delete: %+v %+v", devices[0].LocationID, devices[0].DepartmentID)
	}
	// Tenant B sees none of it.
	if body := f.do(t, http.MethodGet, "/api/v1/org-units", "token-b").Body.String(); strings.Contains(body, "Finance") {
		t.Errorf("tenant B sees A's structure: %s", body)
	}
}

func TestQuotasAreEnforcedWithClearErrorsAndBrandingReachesTheBundle(t *testing.T) {
	f := platFixture(t, nil)
	ctx := context.Background()
	one, two := int64(1), int64(2)

	// Only the platform sets quotas in the multi-tenant service.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/quotas", "token-a-owner", map[string]any{"max_devices": 5}); rec.Code != http.StatusForbidden {
		t.Errorf("owner PUT in multi-tenant = %d", rec.Code)
	}
	body, _ := json.Marshal(map[string]any{"max_devices": one, "max_api_calls_per_day": two, "max_storage_bytes": 10})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/platform/tenants/"+f.tenantA.Slug+"/quotas", bytes.NewReader(body))
	req.Header.Set("X-Platform-Token", "platform-secret-for-tests")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("platform PUT = %d %s", rec.Code, rec.Body)
	}

	// Devices: the one enrolled fills it; re-enrolling it is fine.
	if _, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: f.tenantA.ID, MachineID: "alpha-2", Hostname: "second", OS: "linux"}); err == nil ||
		!strings.Contains(err.Error(), "device quota (1 devices)") {
		t.Errorf("second device: %v", err)
	}
	if _, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: f.tenantA.ID, MachineID: "alpha-1", Hostname: "alpha-laptop", OS: "windows"}); err != nil {
		t.Errorf("re-enrolment: %v", err)
	}

	// API calls: bearer-token traffic past the daily quota is 429.
	key, _ := f.createAPIKey(t, "token-a", "quota-probe", []string{"events:read"}, 30)
	for i := 0; i < 2; i++ {
		if rec := f.do(t, http.MethodGet, "/api/v1/events", key); rec.Code != http.StatusOK {
			t.Fatalf("call %d = %d %s", i, rec.Code, rec.Body)
		}
	}
	rec = f.do(t, http.MethodGet, "/api/v1/events", key)
	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "quota_exceeded" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over quota = %d %s", rec.Code, rec.Body)
	}
	// A person's console is not counted against it.
	if rec := f.do(t, http.MethodGet, "/api/v1/events", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("console over the API quota = %d", rec.Code)
	}

	// Storage.
	if _, err := f.env.DB.AddControlEvidence(ctx, f.tenantA.ID, store.ControlEvidence{
		FrameworkID: "dpdp", ControlRef: "a1", Filename: "x.pdf", ContentType: "application/pdf",
		Content: []byte("more than ten bytes of evidence"),
	}, f.addOwner(t).ID); err == nil || !strings.Contains(err.Error(), "storage quota") {
		t.Errorf("evidence past the storage quota: %v", err)
	}

	q := decode(t, f.do(t, http.MethodGet, "/api/v1/quotas", "token-a").Body)
	if use := q["use"].(map[string]any); use["devices"] != float64(1) || use["api_calls_today"].(float64) < 2 {
		t.Errorf("use = %v", use)
	}

	// Branding.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/branding", "token-a-analyst", map[string]any{"product_name": "X"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst branding = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/branding", "token-a", map[string]any{"product_name": "Alpha <b>", "primary_color": "#0f766e"}); rec.Code != http.StatusBadRequest {
		t.Errorf("markup in the name = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/branding", "token-a", map[string]any{"product_name": "Alpha Shield", "primary_color": "red"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a named colour = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/branding", "token-a", map[string]any{"product_name": "Alpha Shield", "primary_color": "#0F766E"}); rec.Code != http.StatusOK {
		t.Fatalf("branding = %d %s", rec.Code, rec.Body)
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	lr := httptest.NewRequest(http.MethodPut, "/api/v1/branding/logo", bytes.NewReader(png))
	lr.Header.Set("Authorization", "Bearer token-a")
	lrec := httptest.NewRecorder()
	f.server.ServeHTTP(lrec, lr)
	if lrec.Code != http.StatusOK {
		t.Fatalf("logo = %d %s", lrec.Code, lrec.Body)
	}
	logo := f.do(t, http.MethodGet, "/api/v1/branding/logo", "token-a-analyst")
	if logo.Code != http.StatusOK || logo.Header().Get("Content-Type") != "image/png" || logo.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("logo GET = %d %v", logo.Code, logo.Header())
	}
	if b := decode(t, f.do(t, http.MethodGet, "/api/v1/branding", "token-a-analyst").Body); b["product_name"] != "Alpha Shield" || b["has_logo"] != true {
		t.Errorf("branding GET = %v", b)
	}
	if b := f.publishAndRead(t); b.Branding == nil || b.Branding.ProductName != "Alpha Shield" || b.Branding.Color != "#0f766e" {
		t.Errorf("bundle branding = %+v", b.Branding)
	}
}

func (f *fixture) oauthToken(t *testing.T, id, secret, scope string, basic bool) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if !basic {
		form.Set("client_id", id)
		form.Set("client_secret", secret)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "198.51.100.40")
	if basic {
		req.SetBasicAuth(id, secret)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestOAuthClientCredentialsMintShortLivedScopedTokens(t *testing.T) {
	f := platFixture(t, nil)
	if rec := f.postJSON(t, "/api/v1/oauth/clients", "token-a-analyst", map[string]any{"name": "x", "scopes": []string{"events:read"}}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst register = %d", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/oauth/clients", "token-a", map[string]any{
		"name": "soar-pull", "scopes": []string{"events:read", "incidents:read"}, "token_ttl_seconds": 600,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body)
	}
	reg := decode(t, rec.Body)
	secret := reg["client_secret"].(string)
	client := reg["client"].(map[string]any)
	id, rowID := client["client_id"].(string), client["id"].(string)

	if rec := f.oauthToken(t, id, "dsdlp_ocs_WRONG", "", true); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "invalid_client") {
		t.Errorf("wrong secret = %d %s", rec.Code, rec.Body)
	}
	if rec := f.oauthToken(t, id, secret, "policies:write", true); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Errorf("unregistered scope = %d %s", rec.Code, rec.Body)
	}
	rec = f.oauthToken(t, id, secret, "", true)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token = %d %s", rec.Code, rec.Body)
	}
	tok := decode(t, rec.Body)
	access := tok["access_token"].(string)
	if tok["token_type"] != "Bearer" || tok["expires_in"] != float64(600) {
		t.Errorf("token response = %v", tok)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/events", access); rec.Code != http.StatusOK {
		t.Errorf("events with the access token = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policies", access); rec.Code != http.StatusForbidden {
		t.Errorf("policies (no scope) = %d", rec.Code)
	}
	narrow := decode(t, f.oauthToken(t, id, secret, "incidents:read", false).Body)["access_token"].(string)
	if rec := f.do(t, http.MethodGet, "/api/v1/events", narrow); rec.Code != http.StatusForbidden {
		t.Errorf("events with an incidents-only token = %d", rec.Code)
	}
	// Access tokens are the client's, not API keys.
	if body := f.do(t, http.MethodGet, "/api/v1/api-keys", "token-a").Body.String(); strings.Contains(body, "oauth:") {
		t.Errorf("an access token is listed as an API key: %s", body)
	}

	// Rotation with a grace keeps the old secret working; without, it ends.
	rot := decode(t, f.postJSON(t, "/api/v1/oauth/clients/"+rowID+"/rotate", "token-a", map[string]any{"grace_hours": 1}).Body)
	secret2 := rot["client_secret"].(string)
	if rec := f.oauthToken(t, id, secret, "", true); rec.Code != http.StatusOK {
		t.Errorf("old secret in the grace = %d", rec.Code)
	}
	rot = decode(t, f.postJSON(t, "/api/v1/oauth/clients/"+rowID+"/rotate", "token-a", map[string]any{"grace_hours": 0}).Body)
	secret3 := rot["client_secret"].(string)
	for _, old := range []string{secret, secret2} {
		if rec := f.oauthToken(t, id, old, "", true); rec.Code != http.StatusUnauthorized {
			t.Errorf("a replaced secret = %d", rec.Code)
		}
	}
	if rec := f.oauthToken(t, id, secret3, "", false); rec.Code != http.StatusOK {
		t.Errorf("the new secret in the form = %d", rec.Code)
	}

	// Revocation ends the client and every token it minted.
	if rec := f.postJSON(t, "/api/v1/oauth/clients/"+rowID+"/revoke", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/events", access); rec.Code != http.StatusUnauthorized {
		t.Errorf("access token after revocation = %d", rec.Code)
	}
	if rec := f.oauthToken(t, id, secret3, "", true); rec.Code != http.StatusUnauthorized {
		t.Errorf("token after revocation = %d", rec.Code)
	}
	for _, a := range []string{"oauth_client.create", "oauth_client.rotate", "oauth_client.revoke", "oauth.token"} {
		if len(f.auditActions(t, f.tenantA.ID, a)) == 0 {
			t.Errorf("%s not audited", a)
		}
	}
	if strings.Contains(fmt.Sprint(f.auditActions(t, f.tenantA.ID, "oauth.token")), access) {
		t.Error("the audit log holds a usable access token")
	}
}

type pushReceiver struct {
	mu      sync.Mutex
	bodies  [][]byte
	sigs    []string
	failing bool
}

func (p *pushReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bodies = append(p.bodies, b)
	p.sigs = append(p.sigs, r.Header.Get("X-DSS-Signature"))
	if p.failing {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func TestEventStreamDeliversAtLeastOnceByPullAndPush(t *testing.T) {
	recv := &pushReceiver{failing: true}
	srv := httptest.NewTLSServer(recv)
	defer srv.Close()
	f := platFixture(t, srv.Client())

	rec := f.postJSON(t, "/api/v1/stream/consumers", "token-a", map[string]any{
		"name": "lake-pull", "kinds": []string{"audit", "incident"}, "mode": "pull",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create pull = %d %s", rec.Code, rec.Body)
	}
	pull := decode(t, rec.Body)["consumer"].(map[string]any)["id"].(string)
	if rec := f.postJSON(t, "/api/v1/stream/consumers", "token-a", map[string]any{
		"name": "bad", "kinds": []string{"audit"}, "mode": "push", "push_url": "http://insecure.example/in",
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("http push url = %d", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/stream/consumers", "token-a", map[string]any{
		"name": "soar-push", "kinds": []string{"audit"}, "mode": "push", "push_url": srv.URL + "/in",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create push = %d %s", rec.Code, rec.Body)
	}
	pushBody := decode(t, rec.Body)
	signing := pushBody["signing_secret"].(string)

	// Something to stream: an audited act.
	if rec := f.postJSON(t, "/api/v1/org-units", "token-a", map[string]any{"kind": "location", "name": "Chennai"}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	read := func() (recs []any, next string) {
		rec := f.do(t, http.MethodGet, "/api/v1/stream/consumers/"+pull+"/events", "token-a-auditor")
		if rec.Code != http.StatusOK {
			t.Fatalf("read = %d %s", rec.Code, rec.Body)
		}
		b := decode(t, rec.Body)
		recs, _ = b["records"].([]any)
		return recs, b["next_cursor"].(string)
	}
	var recs []any
	var next string
	// The stream reads only below the oldest transaction still open, so the
	// org unit's audit row can lag the earlier ones by a moment: read until it
	// is there rather than taking the first non-empty page.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(fmt.Sprint(recs), "org_unit.create") && time.Now().Before(deadline) {
		recs, next = read()
		if !strings.Contains(fmt.Sprint(recs), "org_unit.create") {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !strings.Contains(fmt.Sprint(recs), "org_unit.create") {
		t.Fatalf("records = %v", recs)
	}
	// Not acknowledged: delivered again.
	again, _ := read()
	if len(again) != len(recs) {
		t.Errorf("unacknowledged records were not redelivered: %d then %d", len(recs), len(again))
	}
	if rec := f.postJSON(t, "/api/v1/stream/consumers/"+pull+"/ack", "token-a", map[string]any{"cursor": "nonsense"}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad cursor = %d", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/stream/consumers/"+pull+"/ack", "token-a", map[string]any{"cursor": next, "count": len(recs)}); rec.Code != http.StatusOK {
		t.Fatalf("ack = %d %s", rec.Code, rec.Body)
	}
	if after, _ := read(); strings.Contains(fmt.Sprint(after), "Chennai") {
		t.Errorf("acknowledged records came back: %v", after)
	}

	// Server-Sent Events from the cursor.
	if rec := f.postJSON(t, "/api/v1/org-units", "token-a", map[string]any{"kind": "location", "name": "Kochi"}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	time.Sleep(200 * time.Millisecond)
	sse := f.do(t, http.MethodGet, "/api/v1/stream/consumers/"+pull+"/sse?wait=0", "token-a")
	if sse.Code != http.StatusOK || sse.Header().Get("Content-Type") != "text/event-stream" ||
		!strings.Contains(sse.Body.String(), "event: audit") || !strings.Contains(sse.Body.String(), "Kochi") {
		t.Errorf("sse = %d %q", sse.Code, sse.Body)
	}

	// A stream:read token pulls but cannot manage.
	key, _ := f.createAPIKey(t, "token-a", "stream-reader", []string{"stream:read"}, 30)
	if rec := f.do(t, http.MethodGet, "/api/v1/stream/consumers/"+pull+"/events", key); rec.Code != http.StatusOK {
		t.Errorf("stream:read pull = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/stream/consumers", key, map[string]any{"name": "nope", "kinds": []string{"audit"}, "mode": "pull"}); rec.Code != http.StatusForbidden {
		t.Errorf("stream:read create = %d", rec.Code)
	}

	// Push: a failure keeps the cursor and is retried later with the same
	// records; a success moves it. Each batch is signed.
	f.server.StreamPushPass(context.Background(), time.Now())
	recv.mu.Lock()
	sent := len(recv.bodies)
	recv.failing = false
	recv.mu.Unlock()
	if sent != 1 {
		t.Fatalf("push attempts = %d", sent)
	}
	f.server.StreamPushPass(context.Background(), time.Now()) // backing off: nothing
	f.server.StreamPushPass(context.Background(), time.Now().Add(time.Hour))
	recv.mu.Lock()
	defer recv.mu.Unlock()
	if len(recv.bodies) != 2 {
		t.Fatalf("push attempts after the retry = %d", len(recv.bodies))
	}
	if !strings.Contains(string(recv.bodies[1]), "Chennai") {
		t.Errorf("the retried batch lost the failed records: %s", recv.bodies[1])
	}
	ts, mac, _ := strings.Cut(strings.TrimPrefix(recv.sigs[1], "t="), ",v1=")
	m := hmac.New(sha256.New, []byte(signing))
	m.Write([]byte(ts + "."))
	m.Write(recv.bodies[1])
	if hex.EncodeToString(m.Sum(nil)) != mac {
		t.Error("the push signature does not verify")
	}
	health := f.do(t, http.MethodGet, "/api/v1/integrations/health", "token-a").Body.String()
	if !strings.Contains(health, `"name":"soar-push (push)"`) {
		t.Errorf("health = %s", health)
	}
}
