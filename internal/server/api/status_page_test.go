package api_test

import (
	"context"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/status"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The public status page and its tenant-leak guards. Written but not compiled
// or run by their author.

const statusAdmin = "platform-status-secret"

// statusFixture serves the status service from the SAME database the fixture's
// tenants live in, so a leak would have something to leak.
func statusFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) {
		o.StatusAdminToken = statusAdmin
		o.Status = status.New(storetest.Start(t).DB, status.Options{SignerLoaded: o.Bundles != nil})
	})
}

func (f *fixture) openIncident(t *testing.T, title, text string) {
	t.Helper()
	rec := f.postStatus(t, "/api/v1/status/incidents", statusAdmin,
		map[string]any{"title": title, "state": "investigating", "text": text})
	if rec.Code != http.StatusCreated {
		t.Fatalf("open incident = %d: %s", rec.Code, rec.Body)
	}
}

func TestPublicStatusPageLeaksNoTenantData(t *testing.T) {
	f := statusFixture(t)
	ctx := context.Background()
	admin := f.env.AdminConn(t)

	// Distinctive tenant-derived values in every place a status probe or an
	// over-eager renderer could reach, including a failing destination.
	secrets := []string{
		"alpha-secret-feed", "beta-secret-feed",
		"secret-soc.alpha.example", "secret-soc.beta.example",
		"alpha-laptop", "beta-laptop",
		"admin@alpha.example", "analyst@alpha.example", "admin@beta.example",
		f.tenantA.Slug, f.tenantB.Slug,
	}
	for _, d := range []struct {
		tenant uuid.UUID
		name   string
		url    string
	}{
		{f.tenantA.ID, "alpha-secret-feed", "https://secret-soc.alpha.example/hook"},
		{f.tenantB.ID, "beta-secret-feed", "https://secret-soc.beta.example/hook"},
	} {
		if _, err := admin.Exec(ctx, `
			insert into siem_destinations (id, tenant_id, name, kind, url, enabled, last_error_at)
			values (gen_random_uuid(), $1, $2, 'webhook', $3, true, now())`,
			d.tenant, d.name, d.url); err != nil {
			t.Fatalf("seed failing destination: %v", err)
		}
	}

	// Every uuid that belongs to any tenant-scoped row.
	rows, err := admin.Query(ctx, `
		select id::text from tenants
		union select id::text from users
		union select id::text from devices
		union select id::text from siem_destinations`)
	if err != nil {
		t.Fatalf("collect tenant uuids: %v", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, id)
	}
	rows.Close()
	if len(secrets) < 14 {
		t.Fatalf("only %d strings to look for; the seed did not take", len(secrets))
	}

	f.openIncident(t, "Delayed webhooks", "We are looking into it.")

	for _, path := range []string{"/public/status", "/api/v1/status"} {
		rec := f.do(t, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
		}
		body := rec.Body.String()
		for _, s := range secrets {
			if strings.Contains(body, s) {
				t.Errorf("GET %s leaks %q", path, s)
			}
		}
		// The failing destination must show only as a count-free note.
		if !strings.Contains(body, "destination") {
			t.Errorf("GET %s lost the sink note", path)
		}
	}
}

func TestPublicStatusPageHeadersAndMarkup(t *testing.T) {
	// A scratch database, so "no incidents" is true: incidents are
	// deployment-wide and other tests leave them behind in the shared one.
	iso := storetest.NewIsolatedEnv(t, "status-page-html")
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Status = status.New(iso.DB, status.Options{SignerLoaded: o.Bundles != nil})
	})
	rec := f.do(t, http.MethodGet, "/public/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /public/status = %d: %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Cache-Control":           "public, max-age=30",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if ct := h.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	for _, need := range []string{`<html lang="en">`, `http-equiv="refresh" content="60"`, "<main>", "<caption>", "No incidents reported."} {
		if !strings.Contains(body, need) {
			t.Errorf("page is missing %q", need)
		}
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Error("the page contains a script element")
	}
}

func TestPublicStatusPageEscapesIncidentText(t *testing.T) {
	f := statusFixture(t)
	f.openIncident(t, `<script>alert(1)</script>`, `<img src=x onerror=alert(2)>`)
	body := f.do(t, http.MethodGet, "/public/status", "").Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<img src=x") {
		t.Fatalf("incident text was not escaped:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("the escaped title is not on the page")
	}
}

func TestPublicStatusPageShowsADegradedComponent(t *testing.T) {
	// No signer: Bundle signing is an outage, which must read as text.
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Bundles = nil
		o.Status = status.New(storetest.Start(t).DB, status.Options{SignerLoaded: false})
	})
	body := f.do(t, http.MethodGet, "/public/status", "").Body.String()
	if !strings.Contains(body, "Outage") || !strings.Contains(body, "Service disruption") {
		t.Errorf("an outage is not stated in words:\n%s", body)
	}
}

// keys returns the sorted key set of a decoded JSON object.
func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestStatusResponseKeysAreAnAllowlist: adding a field to the public body fails
// this test, so a reviewer has to extend the list on purpose and look at what
// it carries.
func TestStatusResponseKeysAreAnAllowlist(t *testing.T) {
	f := statusFixture(t)
	f.openIncident(t, "Allowlist", "Probe.")

	body := decode(t, f.do(t, http.MethodGet, "/api/v1/status", "").Body)

	check := func(level string, got map[string]any, want ...string) {
		t.Helper()
		sort.Strings(want)
		if g := keys(got); !reflect.DeepEqual(g, want) {
			t.Errorf("%s keys = %v, want exactly %v", level, g, want)
		}
	}
	check("status", body, "components", "incidents", "overall", "region", "updated_at")

	components, _ := body["components"].([]any)
	if len(components) == 0 {
		t.Fatal("no components")
	}
	check("component", components[0].(map[string]any), "history", "name", "note", "status", "uptime_90d")

	incidents, _ := body["incidents"].([]any)
	if len(incidents) == 0 {
		t.Fatal("no incidents")
	}
	inc := incidents[0].(map[string]any)
	check("incident", inc, "created_at", "id", "region", "state", "title", "updated_at", "updates")
	updates, _ := inc["updates"].([]any)
	if len(updates) == 0 {
		t.Fatal("no updates")
	}
	check("update", updates[0].(map[string]any), "created_at", "state", "text")
}
