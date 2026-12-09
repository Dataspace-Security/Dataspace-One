package api_test

import (
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
)

func TestAgentPushIsOffByDefaultAndGuarded(t *testing.T) {
	off := newFixture(t)
	body := map[string]any{"host": "127.0.0.1"}
	if rec := off.send(t, http.MethodPost, "/api/v1/devices/push/probe", "token-a", body); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled server = %d", rec.Code)
	}

	f := newFixtureWithOptions(t, func(o *api.Options) { o.AgentPush = true; o.InstallerURL = "https://one.example.com" })
	if rec := f.send(t, http.MethodPost, "/api/v1/devices/push/probe", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "::1"} {
		rec := f.send(t, http.MethodPost, "/api/v1/devices/push/probe", "token-a", map[string]any{"host": host})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("probe %s = %d %s", host, rec.Code, rec.Body)
		}
	}
	push := map[string]any{"host": "10.0.0.5", "username": "root", "password": "x", "reason": "new laptop"}
	if rec := f.send(t, http.MethodPost, "/api/v1/devices/push", "token-a", push); rec.Code != http.StatusBadRequest {
		t.Errorf("push without a confirmed host key = %d %s", rec.Code, rec.Body)
	}
	push["host_key_sha256"] = "SHA256:abc"
	delete(push, "reason")
	if rec := f.send(t, http.MethodPost, "/api/v1/devices/push", "token-a", push); rec.Code != http.StatusBadRequest {
		t.Errorf("push without a reason = %d %s", rec.Code, rec.Body)
	}

	push["reason"] = "new laptop"
	push["os"] = "windows"
	push["username"] = "a;b"
	if rec := f.send(t, http.MethodPost, "/api/v1/devices/push", "token-a", push); rec.Code != http.StatusBadRequest {
		t.Errorf("windows account with ';' = %d %s", rec.Code, rec.Body)
	}
	push["os"] = "solaris"
	if rec := f.send(t, http.MethodPost, "/api/v1/devices/push", "token-a", push); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown os = %d", rec.Code)
	}
}
