package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The public status page: readable by anyone, says nothing about any
// tenant, and the only way to write to it is the platform-level token.

func TestStatusPageNeedsNoSignInAndCarriesNoTenantData(t *testing.T) {
	// The sink probe is deployment-wide by design (see OutboundSinkHealth), so
	// on the package's shared database it would count every failing
	// destination other tests left behind. A scratch database keeps "healthy
	// fixture" true to its name.
	iso := storetest.NewIsolatedEnv(t, "status-page")
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Status = status.New(iso.DB, status.Options{SignerLoaded: o.Bundles != nil})
	})

	rec := f.do(t, http.MethodGet, "/api/v1/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/status without credentials = %d: %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	for _, leak := range []string{f.tenantA.Slug, f.tenantB.Slug, "@alpha.example", "@beta.example"} {
		if strings.Contains(raw, leak) {
			t.Errorf("status body mentions %q -- a public page must carry no tenant data", leak)
		}
	}

	body := decode(t, rec.Body)
	if body["overall"] != "ok" {
		t.Errorf("overall = %v, want ok on a healthy fixture", body["overall"])
	}
	components, _ := body["components"].([]any)
	if len(components) != 6 {
		t.Fatalf("got %d components, want 6", len(components))
	}
	want := []string{"Console", "Agent API", "Event ingestion", "Bundle signing", "Webhooks & SIEM", "Sign-in (SSO, email codes)"}
	for i, c := range components {
		row := c.(map[string]any)
		if row["name"] != want[i] {
			t.Errorf("component %d = %v, want %s", i, row["name"], want[i])
		}
		if row["status"] != "ok" {
			t.Errorf("%v = %v (%v), want ok", row["name"], row["status"], row["note"])
		}
		history, _ := row["history"].([]any)
		if len(history) != 90 {
			t.Errorf("%v history has %d cells, want 90", row["name"], len(history))
		}
		// The tables are deployment-wide, so another test's sampling tick may
		// already have written rows into this database: uptime is either
		// null (no samples yet) or a real percentage, never a made-up 100.
		if up, ok := row["uptime_90d"].(float64); row["uptime_90d"] != nil && (!ok || up < 0 || up > 100) {
			t.Errorf("%v uptime = %v, want null or a percentage", row["name"], row["uptime_90d"])
		}
	}
	if incidents, _ := body["incidents"].([]any); incidents == nil {
		t.Error("incidents is missing or null; want an empty list")
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age=30") {
		t.Errorf("Cache-Control = %q, want a 30 s public cache", cc)
	}
}

func TestStatusIncidentWritesAreOffUntilATokenIsConfigured(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/status/incidents", "token-a", map[string]any{
		"title": "x", "text": "y",
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without -status-admin-token = %d, want 503: %s", rec.Code, rec.Body)
	}
}

// postStatus posts from a fresh source address each time: the incident
// writes are throttled per source, and the test database is shared.
func (f *fixture) postStatus(t *testing.T, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return f.postStatusFrom(t, path, token, "status-"+uuid.NewString(), body)
}

func (f *fixture) postStatusFrom(t *testing.T, path, token, source string, body any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("X-Forwarded-For", source)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// The platform token cannot be guessed at line rate: twenty attempts from
// one source in five minutes, then 429 -- even for the right token -- while
// another source is unaffected. The same budget platformAuthorized gives
// the account operations.
func TestStatusIncidentWritesAreThrottledPerSource(t *testing.T) {
	const admin = "platform-status-secret"
	f := newFixtureWithOptions(t, func(o *api.Options) { o.StatusAdminToken = admin })
	incident := map[string]any{"title": "Probe", "state": "investigating", "text": "Throttle test."}
	source := "status-" + uuid.NewString()

	for i := 1; i <= 20; i++ {
		if rec := f.postStatusFrom(t, "/api/v1/status/incidents", "guess-"+uuid.NewString(), source, incident); rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d = %d, want 401", i, rec.Code)
		}
	}
	rec := f.postStatusFrom(t, "/api/v1/status/incidents", admin, source, incident)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("21st attempt with the right token = %d, want 429 (body %s)", rec.Code, rec.Body)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 carries no Retry-After")
	}
	if rec := f.postStatus(t, "/api/v1/status/incidents", admin, incident); rec.Code != http.StatusCreated {
		t.Errorf("another source with the right token = %d, want 201 (body %s)", rec.Code, rec.Body)
	}
}

func TestStatusIncidentsNeedThePlatformTokenNotAConsoleRole(t *testing.T) {
	const admin = "platform-status-secret"
	f := newFixtureWithOptions(t, func(o *api.Options) { o.StatusAdminToken = admin })
	incident := map[string]any{
		"title": "Delayed event writes", "state": "investigating",
		"text": "Elevated write latency on the event path. Console may show stale counts.",
	}

	// A tenant administrator's own credential is not the platform token.
	for _, token := range []string{"", "token-a", "token-b", "nearly-" + admin} {
		if rec := f.postStatus(t, "/api/v1/status/incidents", token, incident); rec.Code != http.StatusUnauthorized {
			t.Errorf("token %q = %d, want 401", token, rec.Code)
		}
	}

	rec := f.postStatus(t, "/api/v1/status/incidents", admin, incident)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	id, _ := created["id"].(string)
	if id == "" || created["state"] != "investigating" {
		t.Fatalf("created = %v", created)
	}

	// The page shows it at once -- the write invalidated the 30 s cache.
	// Found by id: the table is deployment-wide and the test database is
	// shared, so other tests' incidents may be listed beside it.
	find := func() map[string]any {
		t.Helper()
		page := decode(t, f.do(t, http.MethodGet, "/api/v1/status", "").Body)
		incidents, _ := page["incidents"].([]any)
		for _, raw := range incidents {
			if inc := raw.(map[string]any); inc["id"] == id {
				return inc
			}
		}
		t.Fatalf("incident %s is not on the page", id)
		return nil
	}
	if inc := find(); inc["title"] != "Delayed event writes" {
		t.Errorf("listed title = %v", inc["title"])
	}

	update := map[string]any{"state": "resolved", "text": "Backlog drained. No event was dropped."}
	if rec := f.postStatus(t, "/api/v1/status/incidents/"+id+"/updates", "token-a", update); rec.Code != http.StatusUnauthorized {
		t.Errorf("update with a console token = %d, want 401", rec.Code)
	}
	if rec := f.postStatus(t, "/api/v1/status/incidents/"+id+"/updates", admin, update); rec.Code != http.StatusCreated {
		t.Fatalf("update = %d: %s", rec.Code, rec.Body)
	}
	if rec := f.postStatus(t, "/api/v1/status/incidents/00000000-0000-0000-0000-000000000000/updates", admin, update); rec.Code != http.StatusNotFound {
		t.Errorf("update on an unknown incident = %d, want 404", rec.Code)
	}
	if rec := f.postStatus(t, "/api/v1/status/incidents/"+id+"/updates", admin, map[string]any{"state": "exploded", "text": "x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("update with an invented state = %d, want 400", rec.Code)
	}

	inc := find()
	if inc["state"] != "resolved" {
		t.Errorf("incident state = %v, want resolved after the update", inc["state"])
	}
	updates, _ := inc["updates"].([]any)
	if len(updates) != 2 {
		t.Fatalf("updates = %d, want 2", len(updates))
	}
	if updates[0].(map[string]any)["state"] != "resolved" {
		t.Error("the timeline is not newest first")
	}
}
