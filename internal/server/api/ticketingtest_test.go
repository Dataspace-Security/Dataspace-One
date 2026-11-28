package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// "Test connection" on a native destination makes one authenticated read
// with the stored credential and creates nothing; admins only; a webhook
// is refused, since its only test would be a ticket.
func TestTestingANativeTicketingDestination(t *testing.T) {
	f := privateFixture(t)
	var mu sync.Mutex
	var seen []string
	sn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		user, pass, _ := r.BasicAuth()
		if user != "svc.dssone" || pass != "the-password" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"User Not Authenticated"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
	}))
	t.Cleanup(sn.Close)

	for _, d := range []map[string]any{
		{"name": "snow", "kind": "servicenow", "url": sn.URL, "secret": "the-password",
			"config": map[string]any{"auth": "basic", "username": "svc.dssone"}},
		{"name": "snow-wrong", "kind": "servicenow", "url": sn.URL, "secret": "not-it",
			"config": map[string]any{"auth": "basic", "username": "svc.dssone"}},
		{"name": "hook", "url": sn.URL},
	} {
		if rec := f.putTicketing(t, "token-a", d); rec.Code != http.StatusOK {
			t.Fatalf("save %v: %d %s", d["name"], rec.Code, rec.Body)
		}
	}

	rec := f.send(t, http.MethodPost, "/api/v1/ticketing/snow/test", "token-a", nil)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["ok"] != true || !strings.Contains(out["detail"].(string), "svc.dssone") {
		t.Fatalf("test = %d %s", rec.Code, rec.Body)
	}
	if f.countAudit(t, "ticketing.test") != 1 {
		t.Error("the test was not audited")
	}

	rec = f.send(t, http.MethodPost, "/api/v1/ticketing/snow-wrong/test", "token-a", nil)
	out = map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["ok"] != false || !strings.Contains(out["error"].(string), "401") ||
		strings.Contains(rec.Body.String(), "not-it") {
		t.Errorf("wrong password = %s", rec.Body)
	}

	if rec := f.send(t, http.MethodPost, "/api/v1/ticketing/hook/test", "token-a", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("webhook test = %d, want 400", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/ticketing/snow/test", "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Errorf("analyst test = %d, want 403", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/ticketing/nope/test", "token-a", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown destination = %d, want 404", rec.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		if !strings.HasPrefix(s, "GET ") {
			t.Errorf("the test wrote to ServiceNow: %s", s)
		}
	}
}
