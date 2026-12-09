package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
)

// PRD 33: an Entra ID connection is saved without exposing its secret, read
// on demand into the estate, and disconnecting removes what only it named.
func TestEntraSourceConnectReadDisconnect(t *testing.T) {
	f := newFixture(t)
	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			if r.ParseForm(); r.Form.Get("client_secret") != "app-secret" && !strings.Contains(r.Header.Get("Authorization"), "Basic") {
				t.Errorf("token request without the secret")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
		case r.URL.Path == "/v1.0/devices":
			fmt.Fprint(w, `{"value":[{"id":"e1","displayName":"HR-LT-77","operatingSystem":"Windows","accountEnabled":true}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer graph.Close()
	f.server.SetCloudReader(cloud.NewReaderWithHosts(graph.Client(), map[string]string{"login": graph.URL, "graph": graph.URL}))

	cfg := map[string]any{"directory_id": "11111111-2222-3333-4444-555555555555", "client_id": "66666666-7777-8888-9999-000000000000"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/discovery/sources/entra", "token-a-analyst",
		map[string]any{"config": cfg, "secret": "app-secret"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst connect = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/discovery/sources/ldap", "token-a",
		map[string]any{"config": cfg, "secret": "x"}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown kind = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/discovery/sources/entra", "token-a",
		map[string]any{"config": map[string]any{"directory_id": "nope"}, "secret": "x"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad config = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/discovery/sources/entra", "token-a",
		map[string]any{"config": cfg, "secret": "app-secret"}); rec.Code != http.StatusOK {
		t.Fatalf("connect = %d %s", rec.Code, rec.Body)
	}
	list := f.do(t, http.MethodGet, "/api/v1/discovery/sources", "token-a")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "app-secret") {
		t.Fatalf("list = %d %s", list.Code, list.Body)
	}

	rec := f.do(t, http.MethodPost, "/api/v1/discovery/sources/entra/read", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["read"] != float64(1) || got["new_without_agent"] != float64(1) {
		t.Fatalf("read result %v", got)
	}
	assets := f.do(t, http.MethodGet, "/api/v1/discovery/assets?source=entra", "token-a")
	if !strings.Contains(assets.Body.String(), "HR-LT-77") {
		t.Fatalf("assets %s", assets.Body)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/discovery/sources/entra", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("disconnect = %d %s", rec.Code, rec.Body)
	}
	if assets := f.do(t, http.MethodGet, "/api/v1/discovery/assets?source=entra", "token-a"); strings.Contains(assets.Body.String(), "HR-LT-77") {
		t.Fatal("machines only Entra named outlived the disconnect")
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/discovery/sources/entra/read", "token-a"); rec.Code != http.StatusConflict {
		t.Fatalf("read after disconnect = %d", rec.Code)
	}
}
