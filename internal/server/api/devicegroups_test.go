package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Device groups scope an enrollment token, and a policy bundle, to less than
// the whole fleet. Both of those endpoints have accepted a device_group_id
// since they were written; what was missing was any way to make a group to
// point one at, so the capability was built end to end and unreachable.

func createGroup(t *testing.T, f *fixture, token, name string) map[string]any {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", token,
		map[string]any{"name": name})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group %q: %d %s", name, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func TestCreateDeviceGroupRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"name": "branch-laptops"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusCreated},
	} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", tc.token, body)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestCreateDeviceGroupRequiresAName(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"empty", map[string]any{"name": ""}},
		{"whitespace only", map[string]any{"name": "   "}},
		{"missing", map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

// A second group with a name already in use answered 500 "internal error":
// the unique constraint fired and nothing translated it. It is the caller's
// mistake, said as one.
func TestCreatingADeviceGroupTwiceIsAConflict(t *testing.T) {
	f := newFixture(t)

	body := map[string]any{"name": "Finance laptops"}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", body); rec.Code != http.StatusCreated {
		t.Fatalf("first create = %d, want 201: %s", rec.Code, rec.Body)
	}
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second create = %d, want 409: %s", rec.Code, rec.Body)
	}
	if msg, _ := decode(t, rec.Body)["error"].(string); !strings.Contains(msg, "already exists") {
		t.Errorf("error = %q, want it to say the name is taken", msg)
	}
}

func TestListDeviceGroupsIsReadableByEveryRole(t *testing.T) {
	f := newFixture(t)
	createGroup(t, f, "token-a", "branch-laptops")

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/device-groups", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", token, rec.Code, rec.Body)
		}
		groups, ok := decode(t, rec.Body)["groups"].([]any)
		if !ok || len(groups) != 1 {
			t.Fatalf("%s: got %d groups, want 1", token, len(groups))
		}
	}
}

func TestDeviceGroupsAreTenantScoped(t *testing.T) {
	f := newFixture(t)
	createGroup(t, f, "token-a", "branch-laptops")

	rec := f.do(t, http.MethodGet, "/api/v1/device-groups", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	groups, _ := decode(t, rec.Body)["groups"].([]any)
	if len(groups) != 0 {
		t.Errorf("tenant B sees %d of tenant A's device groups", len(groups))
	}
}

func TestCreatingADeviceGroupIsAudited(t *testing.T) {
	f := newFixture(t)

	before := f.countAudit(t, "device_group.create")
	createGroup(t, f, "token-a", "branch-laptops")
	if got := f.countAudit(t, "device_group.create") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "device_group.create")
	if detail["name"] != "branch-laptops" {
		t.Errorf("the audit entry does not carry the name: %v", detail)
	}
}

// TestADeviceGroupCanScopeAnEnrollmentToken is the point of the feature: a
// group made through this endpoint is one an enrollment token can actually
// be scoped to, and the token created from it says so.
func TestADeviceGroupCanScopeAnEnrollmentToken(t *testing.T) {
	f := newFixture(t)
	group := createGroup(t, f, "token-a", "branch-laptops")
	groupID, _ := group["ID"].(string)
	if groupID == "" {
		t.Fatalf("no ID in the created group: %v", group)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/enrollment-tokens", "token-a",
		map[string]any{
			"label": "branch rollout", "expires_in_days": 7,
			"device_group_id": groupID,
		})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	if created["device_group_id"] != groupID {
		t.Errorf("created token's device_group_id = %v, want %v", created["device_group_id"], groupID)
	}

	// And the listing says so too -- an admin revisiting the page needs to
	// see which group a token enrolls into, not just that one was picked at
	// creation.
	rec = f.do(t, http.MethodGet, "/api/v1/enrollment-tokens", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list tokens: %d %s", rec.Code, rec.Body)
	}
	tokens, _ := decode(t, rec.Body)["tokens"].([]any)
	if len(tokens) != 1 {
		t.Fatalf("got %d tokens, want 1", len(tokens))
	}
	first, _ := tokens[0].(map[string]any)
	if first["device_group_id"] != groupID {
		t.Errorf("listed token's device_group_id = %v, want %v", first["device_group_id"], groupID)
	}
}

// TestADeviceGroupCanScopeABundlePublish: the other half of the same gap --
// publishBundle has accepted device_group_id since it was written, and a
// group made through this endpoint is one it actually accepts.
func TestADeviceGroupCanScopeABundlePublish(t *testing.T) {
	f := newFixture(t)
	group := createGroup(t, f, "token-a", "branch-laptops")
	groupID, _ := group["ID"].(string)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/bundles/publish", "token-a",
		map[string]any{"device_group_id": groupID, "allow_empty": true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish: %d %s", rec.Code, rec.Body)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/bundles", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list bundles: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Bundles []struct {
			DeviceGroupID *string `json:"device_group_id"`
		} `json:"bundles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Bundles) != 1 {
		t.Fatalf("got %d bundles, want 1", len(body.Bundles))
	}
	if body.Bundles[0].DeviceGroupID == nil || *body.Bundles[0].DeviceGroupID != groupID {
		t.Errorf("published bundle's device_group_id = %v, want %v",
			body.Bundles[0].DeviceGroupID, groupID)
	}
}
