package api

import (
	"net/http"
	"testing"
)

// requiredScope is a pure function of the method and path, so its whole
// contract fits in a table: which surface a path belongs to, which verb
// means read, and which requests no scope can cover at all.
func TestRequiredScope(t *testing.T) {
	cases := []struct {
		method, path string
		want         string
		ok           bool
	}{
		{http.MethodGet, "/api/v1/events", "events:read", true},
		{http.MethodHead, "/api/v1/events", "events:read", true},
		{http.MethodGet, "/api/v1/events/removable", "events:read", true},
		{http.MethodGet, "/api/v1/events/0193/evidence", "events:read", true},
		// Events have no write scope: a POST there is refused, not read-waved.
		{http.MethodPost, "/api/v1/events", "events:read", false},

		{http.MethodGet, "/api/v1/incidents", "incidents:read", true},
		{http.MethodGet, "/api/v1/incidents/0193/notes", "incidents:read", true},
		{http.MethodPost, "/api/v1/incidents/0193/resolve", "incidents:write", true},
		{http.MethodPost, "/api/v1/incidents/0193/notes", "incidents:write", true},
		{http.MethodDelete, "/api/v1/incidents/0193", "incidents:write", true},

		{http.MethodGet, "/api/v1/devices", "devices:read", true},
		{http.MethodGet, "/api/v1/devices/0193", "devices:read", true},
		{http.MethodPost, "/api/v1/devices/0193/retire", "devices:read", false},
		// A sibling route sharing the first eight characters is not a device.
		{http.MethodGet, "/api/v1/device-groups", "", false},

		{http.MethodGet, "/api/v1/policies", "policies:read", true},
		{http.MethodGet, "/api/v1/policies/0193/versions", "policies:read", true},
		{http.MethodPost, "/api/v1/policies", "policies:write", true},
		{http.MethodPut, "/api/v1/policies/0193", "policies:write", true},
		{http.MethodPost, "/api/v1/policies/simulate", "policies:write", true},
		{http.MethodGet, "/api/v1/device-control/rules", "policies:read", true},
		{http.MethodPost, "/api/v1/device-control/order", "policies:write", true},
		{http.MethodGet, "/api/v1/bundles", "policies:read", true},
		{http.MethodPost, "/api/v1/bundles/publish", "policies:write", true},

		// Patch bundle intake: upload only, nothing else under /patch.
		{http.MethodPost, "/api/v1/patch/bundles", "patch:intake", true},
		{http.MethodPost, "/api/v1/patch/held", "patch:intake", true},
		{http.MethodGet, "/api/v1/patch/bundles", "patch:intake", false},
		{http.MethodPost, "/api/v1/patch/packages/x/approve", "", false},

		// The acts that take protection off the fleet, and the state they
		// change: protection:disable, which the handler also insists be on
		// an owner-role token.
		{http.MethodPut, "/api/v1/enforcement", "protection:disable", true},
		{http.MethodGet, "/api/v1/enforcement", "protection:disable", true},
		{http.MethodPut, "/api/v1/security/agent", "protection:disable", true},
		{http.MethodPost, "/api/v1/devices/0193/uninstall-code", "protection:disable", true},
		// Rotation is not one of them; nor is a deeper path that only ends
		// the same way.
		{http.MethodPost, "/api/v1/security/agent/rotate", "", false},
		{http.MethodPost, "/api/v1/devices/0193/x/uninstall-code", "devices:read", false},

		// Nothing script-shaped names these.
		{http.MethodGet, "/api/v1/tenant", "", false},
		{http.MethodGet, "/api/v1/users", "", false},
		{http.MethodGet, "/api/v1/audit", "", false},
		{http.MethodGet, "/api/v1/api-keys", "", false},
		{http.MethodGet, "/api/v1/session", "", false},
		{http.MethodGet, "/api/v1/eventsx", "", false},
		{http.MethodGet, "/healthz", "", false},
	}
	for _, c := range cases {
		got, ok := requiredScope(c.method, c.path)
		if got != c.want || ok != c.ok {
			t.Errorf("requiredScope(%s %s) = (%q, %v), want (%q, %v)", c.method, c.path, got, ok, c.want, c.ok)
		}
	}
}

func TestScopeAllows(t *testing.T) {
	if !scopeAllows(nil, http.MethodGet, "/api/v1/tenant") {
		t.Error("a token with no scopes must keep everything its role allows")
	}
	if !scopeAllows([]string{"events:read"}, http.MethodGet, "/api/v1/events") {
		t.Error("events:read must allow GET /api/v1/events")
	}
	if scopeAllows([]string{"events:read"}, http.MethodGet, "/api/v1/incidents") {
		t.Error("events:read must not allow GET /api/v1/incidents")
	}
	if scopeAllows([]string{"events:read"}, http.MethodGet, "/api/v1/tenant") {
		t.Error("a scoped token must be refused a surface no scope names")
	}
	if !scopeAllows([]string{"incidents:read", "incidents:write"}, http.MethodPost, "/api/v1/incidents/x/resolve") {
		t.Error("incidents:write must allow a resolve")
	}
	if scopeAllows([]string{"incidents:read"}, http.MethodPost, "/api/v1/incidents/x/resolve") {
		t.Error("incidents:read must not allow a resolve")
	}
}

func TestAPIKeyRoleIsTheSmallestThatCoversTheScopes(t *testing.T) {
	if got := apiKeyRole([]string{"events:read", "incidents:write"}); got != "analyst" {
		t.Errorf("role = %q, want analyst", got)
	}
	if got := apiKeyRole([]string{"policies:read", "policies:write"}); got != "admin" {
		t.Errorf("role = %q, want admin", got)
	}
	if got := apiKeyRole([]string{"patch:intake"}); got != "admin" {
		t.Errorf("patch:intake role = %q, want admin (bundle upload is owner/admin only)", got)
	}
}

func TestAPIKeyAccountEmailFoldsTheName(t *testing.T) {
	cases := map[string]string{
		"splunk-pull":       "splunk-pull@api-keys.invalid",
		"Board Report (Q3)": "board-report--q3-@api-keys.invalid",
		"ci.policy_lint":    "ci.policy_lint@api-keys.invalid",
	}
	for name, want := range cases {
		if got := apiKeyAccountEmail(name); got != want {
			t.Errorf("apiKeyAccountEmail(%q) = %q, want %q", name, got, want)
		}
	}
}
