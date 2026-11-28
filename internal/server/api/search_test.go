package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// --- Search: the command palette's one endpoint ---------------------------

func searchGroup(t *testing.T, body map[string]any, group string) []map[string]any {
	t.Helper()
	raw, ok := body[group].([]any)
	if !ok {
		t.Fatalf("response has no %q group: %v", group, body)
	}
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func (f *fixture) search(t *testing.T, token, q string) (int, map[string]any) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/search?q="+url.QueryEscape(q), token)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	return rec.Code, decode(t, rec.Body)
}

func TestSearchFindsEachKindOfThing(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "PII exfil via web upload", true)
	incidentID, _ := seedIncident(t, f, f.tenantA, []byte("SECRETNEEDLE"))
	if rec := f.upload(t, "token-a", "customers-in", 1, "name,email\nPriya,priya@acme.example\n"); rec.Code != http.StatusCreated {
		t.Fatalf("upload dataset: %d %s", rec.Code, rec.Body)
	}

	// Substring, case-insensitive: "LAPTOP" finds alpha-laptop.
	code, body := f.search(t, "token-a", "LAPTOP")
	if code != http.StatusOK {
		t.Fatalf("search: %d", code)
	}
	devices := searchGroup(t, body, "devices")
	if len(devices) != 1 || devices[0]["hostname"] != "alpha-laptop" {
		t.Fatalf("devices = %v, want alpha-laptop", devices)
	}
	// The last actor seen on the device rides along, from the seeded event.
	if devices[0]["user"] != "priya@alpha.example" || devices[0]["status"] != "monitor" {
		t.Errorf("device row = %v, want user priya@alpha.example and status monitor", devices[0])
	}
	// Every group is present even when empty, so the client never branches
	// on a missing key.
	for _, g := range []string{"users", "incidents", "policies", "datasets"} {
		if _, ok := body[g].([]any); !ok {
			t.Errorf("group %q missing from response", g)
		}
	}

	_, body = f.search(t, "token-a", "priya")
	incidents := searchGroup(t, body, "incidents")
	if len(incidents) != 1 || incidents[0]["id"] != incidentID.String() {
		t.Fatalf("incidents = %v, want the seeded incident", incidents)
	}
	if incidents[0]["summary"] != "High · usb" || incidents[0]["status"] != "new" ||
		incidents[0]["risk_score"] != float64(72) || incidents[0]["user"] != "priya@alpha.example" {
		t.Errorf("incident row = %v", incidents[0])
	}

	_, body = f.search(t, "token-a", "pii")
	policies := searchGroup(t, body, "policies")
	if len(policies) != 1 || policies[0]["name"] != "PII exfil via web upload" ||
		policies[0]["enabled"] != true || policies[0]["severity"] != "high" {
		t.Fatalf("policies = %v", policies)
	}

	_, body = f.search(t, "token-a", "customers")
	datasets := searchGroup(t, body, "datasets")
	if len(datasets) != 1 || datasets[0]["name"] != "customers-in" || datasets[0]["records"] != float64(1) {
		t.Fatalf("datasets = %v", datasets)
	}

	_, body = f.search(t, "token-a", "auditor@")
	users := searchGroup(t, body, "users")
	if len(users) != 1 || users[0]["email"] != "auditor@alpha.example" || users[0]["role"] != "auditor" {
		t.Fatalf("users = %v", users)
	}
}

// Event contents are behind the evidence grant; the search box must not be a
// way around it. The seeded event's path and evidence both contain words
// that match nothing here.
func TestSearchNeverReadsEventContents(t *testing.T) {
	f := newFixture(t)
	seedIncident(t, f, f.tenantA, []byte("SECRETNEEDLE"))

	for _, q := range []string{"SECRETNEEDLE", "customers.csv", "file_copy"} {
		_, body := f.search(t, "token-a-evidence", q)
		for _, g := range []string{"devices", "users", "incidents", "policies", "datasets"} {
			if hits := searchGroup(t, body, g); len(hits) != 0 {
				t.Errorf("query %q found %d %s; event contents must not be searchable", q, len(hits), g)
			}
		}
	}
}

func TestSearchIsScopedByRole(t *testing.T) {
	f := newFixture(t)
	seedIncident(t, f, f.tenantA, nil)

	// An auditor reads: devices and incidents come back like anyone else's.
	_, body := f.search(t, "token-a-auditor", "alpha")
	if n := len(searchGroup(t, body, "devices")); n != 1 {
		t.Errorf("auditor got %d devices, want 1", n)
	}
	_, body = f.search(t, "token-a-auditor", "priya")
	if n := len(searchGroup(t, body, "incidents")); n != 1 {
		t.Errorf("auditor got %d incidents, want 1", n)
	}

	// Console accounts open on an owner/admin-only page, so only those roles
	// get them as results. The group is still present, and empty.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		_, body = f.search(t, token, "alpha.example")
		if n := len(searchGroup(t, body, "users")); n != 0 {
			t.Errorf("%s got %d users, want 0", token, n)
		}
	}
	_, body = f.search(t, "token-a", "alpha.example")
	if n := len(searchGroup(t, body, "users")); n != 4 {
		t.Errorf("admin got %d users, want 4", n)
	}
}

func TestSearchIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Alpha only policy", true)
	seedIncident(t, f, f.tenantA, nil)

	for _, q := range []string{"alpha", "priya", "Alpha only"} {
		_, body := f.search(t, "token-b", q)
		for _, g := range []string{"devices", "users", "incidents", "policies", "datasets"} {
			if hits := searchGroup(t, body, g); len(hits) != 0 {
				t.Errorf("tenant B searching %q saw %d of tenant A's %s", q, len(hits), g)
			}
		}
	}
	_, body := f.search(t, "token-b", "beta")
	if devices := searchGroup(t, body, "devices"); len(devices) != 1 || devices[0]["hostname"] != "beta-laptop" {
		t.Errorf("tenant B searching its own fleet got %v", devices)
	}
}

func TestSearchRejectsAnEmptyQuery(t *testing.T) {
	f := newFixture(t)

	for _, target := range []string{"/api/v1/search", "/api/v1/search?q=", "/api/v1/search?q=%20%20"} {
		if rec := f.do(t, http.MethodGet, target, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", target, rec.Code)
		}
	}
	long := make([]byte, 201)
	for i := range long {
		long[i] = 'a'
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/search?q="+string(long), "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("201-character query: got %d, want 400", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/search?q=alpha", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: got %d, want 401", rec.Code)
	}
}

func TestSearchCapsEachGroup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := 0; i < 7; i++ {
		if _, err := f.env.DB.EnrollDevice(ctx, store.Device{
			TenantID: f.tenantA.ID, MachineID: "cap-" + string(rune('a'+i)),
			Hostname: "cap-" + string(rune('a'+i)), OS: "windows",
		}); err != nil {
			t.Fatal(err)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/search?q=cap-&limit=50", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("search: %d", rec.Code)
	}
	if n := len(searchGroup(t, decode(t, rec.Body), "devices")); n != 5 {
		t.Errorf("limit=50 returned %d devices, want the cap of 5", n)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/search?q=cap-&limit=2", "token-a")
	if n := len(searchGroup(t, decode(t, rec.Body), "devices")); n != 2 {
		t.Errorf("limit=2 returned %d devices, want 2", n)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/search?q=cap-", "token-a")
	if n := len(searchGroup(t, decode(t, rec.Body), "devices")); n != 5 {
		t.Errorf("no limit returned %d devices, want 5", n)
	}
}

// Pasting a whole hostname or an incident id lands on that one thing and
// nothing else, even when the text would also match users or other devices.
func TestSearchShortCircuitsOnAnExactHit(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	if _, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: f.tenantA.ID, MachineID: "alpha-2", Hostname: "alpha-laptop-2", OS: "windows",
	}); err != nil {
		t.Fatal(err)
	}

	_, body := f.search(t, "token-a", "Alpha-Laptop")
	if body["exact"] != true {
		t.Errorf("exact hostname: exact = %v, want true", body["exact"])
	}
	if devices := searchGroup(t, body, "devices"); len(devices) != 1 || devices[0]["hostname"] != "alpha-laptop" {
		t.Errorf("exact hostname returned %v", devices)
	}
	if n := len(searchGroup(t, body, "users")); n != 0 {
		t.Errorf("exact hostname still returned %d users", n)
	}

	_, body = f.search(t, "token-a", incidentID.String())
	if body["exact"] != true {
		t.Errorf("incident id: exact = %v, want true", body["exact"])
	}
	if incidents := searchGroup(t, body, "incidents"); len(incidents) != 1 || incidents[0]["id"] != incidentID.String() {
		t.Errorf("incident id returned %v", incidents)
	}

	// Another tenant pasting the same id gets nothing, not the incident.
	_, body = f.search(t, "token-b", incidentID.String())
	if body["exact"] != false || len(searchGroup(t, body, "incidents")) != 0 {
		t.Errorf("tenant B resolved tenant A's incident id: %v", body)
	}
}

// TestSearchFindsAnIncidentByItsNumber: the console names incidents INC-0006
// everywhere, and the palette's hint says an incident id finds one. Typing
// the number the page shows must land on it, with the number in the row.
func TestSearchFindsAnIncidentByItsNumber(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	inc, err := f.env.DB.GetIncident(context.Background(), f.tenantA.ID, incidentID)
	if err != nil {
		t.Fatal(err)
	}
	if inc.Number == 0 {
		t.Skip("this schema gives seeded incidents no number")
	}
	for _, q := range []string{
		fmt.Sprintf("INC-%04d", inc.Number), fmt.Sprintf("inc-%d", inc.Number), fmt.Sprintf("INC %d", inc.Number),
	} {
		_, body := f.search(t, "token-a", q)
		incidents := searchGroup(t, body, "incidents")
		if body["exact"] != true || len(incidents) != 1 || incidents[0]["id"] != incidentID.String() {
			t.Errorf("%q: exact=%v incidents=%v, want the one incident", q, body["exact"], incidents)
			continue
		}
		if got, _ := incidents[0]["number"].(float64); int64(got) != inc.Number {
			t.Errorf("%q: number = %v, want %d", q, incidents[0]["number"], inc.Number)
		}
	}
	// Another tenant's number space is its own.
	_, body := f.search(t, "token-b", fmt.Sprintf("INC-%04d", inc.Number))
	for _, i := range searchGroup(t, body, "incidents") {
		if i["id"] == incidentID.String() {
			t.Error("tenant B found tenant A's incident by number")
		}
	}
}
