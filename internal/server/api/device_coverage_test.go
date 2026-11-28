package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Device protection, "what applies here" and coverage gaps through the API:
// the device page's one read, the fleet's gap list, the silent-hours setting,
// and the member view -- each tenant-scoped and readable by every role, with
// the setting admin-only.

func (f *fixture) deviceOf(t *testing.T, tenant store.Tenant) store.Device {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v %v", devices, err)
	}
	return devices[0]
}

func (f *fixture) protection(t *testing.T, token, deviceID string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/devices/"+deviceID+"/protection", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("protection = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func gapKinds(body map[string]any) []string {
	var out []string
	for _, g := range body["gaps"].([]any) {
		out = append(out, g.(map[string]any)["kind"].(string))
	}
	return out
}

func appliedByName(body map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	applies := body["applies"].(map[string]any)
	for _, p := range applies["policies"].([]any) {
		m := p.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

func TestDeviceProtectionSaysWhatAppliesAndWhatToFix(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	device := f.deviceOf(t, f.tenantA)

	f.policy(t, "Block USB everywhere", true)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Only the CFO's laptop", "severity": "high", "eval_order": 20, "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"device": map[string]any{"ids": []string{"some-other-device"}}},
			}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create narrowed policy: %d %s", rec.Code, rec.Body)
	}

	// Published, but the rollout sits in the pilot ring and this device is in
	// a derived ring: the version exists and it is waiting.
	published := f.publish(t, map[string]any{"note": "first"})
	version := int64(published["version"].(float64))
	body := f.protection(t, "token-a", device.ID.String())
	pol := body["policy"].(map[string]any)
	if pol["latest"] != float64(version) || pol["due"] != float64(0) || pol["waiting_on_ring"] != true ||
		pol["scope"] != "All devices" {
		t.Errorf("before the ring is reached, policy = %v", pol)
	}
	// It never checked in, so it has no gaps yet, and nothing it runs.
	if len(gapKinds(body)) != 0 {
		t.Errorf("a device enrolled moments ago has gaps: %v", gapKinds(body))
	}
	if src := body["applies"].(map[string]any)["source"]; src != "none" {
		t.Errorf("applies source = %v, want none", src)
	}

	// The device reports running it, set to enforce with nothing attached and
	// no extension.
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, device.ID, time.Now(), version, store.DeviceHealth{
		Mode: "enforce", ShimHealthy: false, ExtensionOK: false, Crashes: 1, VerdictTimeouts: 3,
	}); err != nil {
		t.Fatal(err)
	}
	body = f.protection(t, "token-a", device.ID.String())
	// The fixture device is a Windows machine, and Windows has no shipping
	// enforcement hook (the minifilter is source only), so an unhealthy shim
	// is the platform_cannot_block gap, not the Linux-only cannot_block.
	if got := gapKinds(body); len(got) != 2 || got[0] != "platform_cannot_block" || got[1] != "extension_missing" {
		t.Errorf("gaps = %v, want platform_cannot_block then extension_missing", got)
	}
	for _, g := range body["gaps"].([]any) {
		if g.(map[string]any)["fix"] == "" {
			t.Errorf("gap without a fix: %v", g)
		}
	}
	enf := body["enforcement"].(map[string]any)
	if enf["mode"] != "enforce" || enf["can_block"] != false || enf["hook_attached"] != false {
		t.Errorf("enforcement = %v", enf)
	}
	health := body["health"].(map[string]any)
	if health["reported"] != true || health["crashes"] != float64(1) || health["verdict_timeouts"] != float64(3) {
		t.Errorf("health = %v", health)
	}

	applies := body["applies"].(map[string]any)
	if applies["source"] != "running" || applies["bundle_version"] != float64(version) ||
		applies["contents_recorded"] != true {
		t.Fatalf("applies = %v", applies)
	}
	policies := appliedByName(body)
	if p := policies["Block USB everywhere"]; p == nil || p["applies"] != "yes" || p["scope"] != "All devices" {
		t.Errorf("tenant-wide policy = %v", p)
	}
	if p := policies["Only the CFO's laptop"]; p == nil || p["applies"] != "no" {
		t.Errorf("a policy narrowed to another device = %v", p)
	}
}

// What the agent found set up for the browser extension reaches the device
// page, and turns the extension gap's fix into the reason: on an unmanaged
// Windows machine Chrome ignores the force-install policy.
func TestDeviceProtectionShowsTheExtensionInstallState(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	device := f.deviceOf(t, f.tenantA)

	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, device.ID, time.Now(), 0, store.DeviceHealth{
		Mode: "monitor", ExtensionOK: false,
		BrowserInstall: &store.BrowserInstall{
			Policy: []string{"chrome", "edge"}, NativeHost: []string{"brave", "chrome", "chromium", "edge"}, Managed: "no",
		},
	}); err != nil {
		t.Fatal(err)
	}
	body := f.protection(t, "token-a", device.ID.String())
	install, ok := body["extension"].(map[string]any)["install"].(map[string]any)
	if !ok || install["managed"] != "no" || len(install["policy"].([]any)) != 2 || len(install["native_host"].([]any)) != 4 {
		t.Fatalf("extension.install = %v", body["extension"])
	}
	var fix string
	for _, g := range body["gaps"].([]any) {
		if g.(map[string]any)["kind"] == "extension_missing" {
			fix, _ = g.(map[string]any)["fix"].(string)
		}
	}
	if !strings.HasPrefix(fix, "Not domain/MDM-managed: Chrome ignores off-store force-install") {
		t.Errorf("extension gap fix = %q", fix)
	}

	// An agent that does not report it clears it rather than leaving the last
	// one's word standing.
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, device.ID, time.Now(), 0, store.DeviceHealth{Mode: "monitor"}); err != nil {
		t.Fatal(err)
	}
	body = f.protection(t, "token-a", device.ID.String())
	if _, present := body["extension"].(map[string]any)["install"]; present {
		t.Errorf("extension.install after an agent without it = %v", body["extension"])
	}
}

func TestDeviceProtectionIsTenantScopedAndOpenToEveryRole(t *testing.T) {
	f := newFixture(t)
	device := f.deviceOf(t, f.tenantA)
	path := "/api/v1/devices/" + device.ID.String() + "/protection"

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, path, token); rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", token, rec.Code, rec.Body)
		}
	}
	if rec := f.do(t, http.MethodGet, path, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant read the device: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/devices/not-a-uuid/protection", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed id: %d", rec.Code)
	}
}

func TestCoverageGapsListAndSettings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devA := f.deviceOf(t, f.tenantA)
	devB := f.deviceOf(t, f.tenantB)

	// A reports from thirty hours ago; B reports insecure transport now.
	if err := f.env.DB.Heartbeat(ctx, f.tenantA.ID, devA.ID, time.Now().Add(-30*time.Hour), 0,
		store.DeviceHealth{ExtensionOK: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.Heartbeat(ctx, f.tenantB.ID, devB.ID, time.Now(), 0,
		store.DeviceHealth{ExtensionOK: true, InsecureTransport: true}); err != nil {
		t.Fatal(err)
	}

	list := func(token string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/devices/coverage", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("coverage = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	body := list("token-a-auditor")
	if body["silent_hours"] != float64(24) || body["with_gaps"] != float64(1) || body["live"] != float64(1) {
		t.Fatalf("coverage A = %v", body)
	}
	devs := body["devices"].([]any)
	if d := devs[0].(map[string]any); d["device_id"] != devA.ID.String() || d["gaps"].([]any)[0].(map[string]any)["kind"] != "silent" {
		t.Errorf("device = %v", d)
	}
	if kinds := body["by_kind"].(map[string]any); kinds["silent"] != float64(1) || kinds["insecure_transport"] != nil {
		t.Errorf("by_kind = %v (tenant B's gap leaked?)", kinds)
	}
	if b := list("token-b"); b["with_gaps"] != float64(1) ||
		b["devices"].([]any)[0].(map[string]any)["device_id"] != devB.ID.String() {
		t.Errorf("coverage B = %v", b)
	}

	// Only an admin changes the threshold; anything else may read it.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/coverage/settings", "token-a-analyst",
		map[string]any{"silent_hours": 72}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst PUT = %d", rec.Code)
	}
	for _, bad := range []int{0, 721} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/coverage/settings", "token-a",
			map[string]any{"silent_hours": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("silent_hours %d = %d", bad, rec.Code)
		}
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/coverage/settings", "token-a", map[string]any{"silent_hours": 72})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["silent_hours"] != float64(72) {
		t.Fatalf("admin PUT = %d", rec.Code)
	}
	if body := list("token-a"); body["with_gaps"] != float64(0) || body["silent_hours"] != float64(72) {
		t.Errorf("after raising the threshold to 72h, coverage = %v", body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/coverage/settings", "token-b"); decode(t, rec.Body)["silent_hours"] != float64(24) {
		t.Error("tenant A's setting reached tenant B")
	}
	var audited int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'coverage.configure'`,
		f.tenantA.ID).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("audit rows = %d, %v", audited, err)
	}
}

func TestMemberPoliciesNameTheRulesThatFollowAPerson(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	analyst, err := f.env.DB.MemberByEmail(ctx, f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}

	f.policy(t, "Block USB everywhere", true)
	for name, user := range map[string]string{
		"Analyst's email": "analyst@alpha.example",
		"Someone else":    "ravi@alpha.example",
	} {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name": name, "severity": "high", "eval_order": 20, "enabled": true,
			"document": map[string]any{
				"match": map[string]any{"all": []any{
					map[string]any{"channel": []string{"email"}},
					map[string]any{"subject": map[string]any{"users": []string{user}}},
				}},
				"action": map[string]any{"verdict": "warn"},
			},
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	f.publish(t, map[string]any{})

	path := "/api/v1/members/" + analyst.ID.String() + "/policies"
	rec := f.do(t, http.MethodGet, path, "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("member policies = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	names := body["names_person"].([]any)
	if len(names) != 1 || names[0].(map[string]any)["name"] != "Analyst's email" {
		t.Errorf("names_person = %v", names)
	}
	scopes := body["scopes"].([]any)
	if len(scopes) != 1 {
		t.Fatalf("scopes = %v", scopes)
	}
	got := map[string]bool{}
	for _, p := range scopes[0].(map[string]any)["policies"].([]any) {
		got[p.(map[string]any)["name"].(string)] = true
	}
	if !got["Block USB everywhere"] || !got["Analyst's email"] || got["Someone else"] {
		t.Errorf("scope policies = %v", got)
	}

	if rec := f.do(t, http.MethodGet, path, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant read the member: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/members/nope/policies", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed id: %d", rec.Code)
	}
}
