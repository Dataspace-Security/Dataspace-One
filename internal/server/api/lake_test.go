package api_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/google/uuid"
)

// withLake enables the lake over a temp filesystem store holding two records
// for tenant A and one for tenant B, all within the last hour.
func (f *fixture) withLake(t *testing.T) {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	sink := lake.NewSink(st, "test", lake.Options{})
	at := time.Now().UTC().Add(-10 * time.Minute)
	mk := func(tenant uuid.UUID) lake.Record {
		return lake.Record{
			TenantID: tenant, DeviceID: uuid.New(), EventID: uuid.NewString(),
			OccurredAt: at, ReceivedAt: at, Channel: "usb", Verdict: "allow",
		}
	}
	for _, r := range []struct {
		tenant uuid.UUID
		n      int
	}{{f.tenantA.ID, 2}, {f.tenantB.ID, 1}} {
		for i := 0; i < r.n; i++ {
			if err := sink.Append(r.tenant, mk(r.tenant)); err != nil {
				t.Fatalf("append: %v", err)
			}
		}
	}
	sink.Flush(context.Background())
	f.server.WithLake(lake.NewObjectScanner(st), true)
}

func TestLakeRoutesAre404WhenTheLakeIsDisabled(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/api/v1/lake/events", "/api/v1/lake/export"} {
		for _, token := range []string{"token-a", "token-a-analyst"} {
			if rec := f.do(t, http.MethodGet, path, token); rec.Code != http.StatusNotFound {
				t.Errorf("GET %s as %s with the lake off = %d, want 404", path, token, rec.Code)
			}
		}
	}
	// Explicitly disabled is the same as never wired.
	f.server.WithLake(nil, true)
	if rec := f.do(t, http.MethodGet, "/api/v1/lake/events", "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("a nil source answered %d, want 404", rec.Code)
	}
}

func TestLakeIsForAdminsAndAuditorsOnly(t *testing.T) {
	f := newFixture(t)
	f.withLake(t)

	for _, path := range []string{"/api/v1/lake/events", "/api/v1/lake/export"} {
		for _, tc := range []struct {
			token string
			want  int
		}{
			{"", http.StatusUnauthorized},
			{"token-a-analyst", http.StatusForbidden},
			{"token-a-auditor", http.StatusOK},
			{"token-a", http.StatusOK},
		} {
			if rec := f.do(t, http.MethodGet, path, tc.token); rec.Code != tc.want {
				t.Errorf("GET %s as %q = %d, want %d: %s", path, tc.token, rec.Code, tc.want, rec.Body)
			}
		}
	}
}

func TestLakeTenantComesFromThePrincipalNotTheQuery(t *testing.T) {
	f := newFixture(t)
	f.withLake(t)

	for _, target := range []string{
		"/api/v1/lake/events",
		"/api/v1/lake/events?tenant_id=" + f.tenantB.ID.String(),
		"/api/v1/lake/events?tenant=" + f.tenantB.Slug,
	} {
		rec := f.do(t, http.MethodGet, target, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", target, rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		records, _ := body["records"].([]any)
		if len(records) != 2 {
			t.Errorf("GET %s returned %d records, want tenant A's 2", target, len(records))
		}
		for _, r := range records {
			if got := r.(map[string]any)["tenant_id"]; got != f.tenantA.ID.String() {
				t.Errorf("GET %s returned a record of tenant %v", target, got)
			}
		}
	}

	// And tenant B's own admin sees only B's.
	rec := f.do(t, http.MethodGet, "/api/v1/lake/events", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B: %d: %s", rec.Code, rec.Body)
	}
	if records, _ := decode(t, rec.Body)["records"].([]any); len(records) != 1 {
		t.Errorf("tenant B got %d records, want its 1", len(records))
	}
}

func TestLakeRejectsBadQueries(t *testing.T) {
	f := newFixture(t)
	f.withLake(t)

	for name, target := range map[string]string{
		"range over 31 days": "/api/v1/lake/events?from=" + time.Now().Add(-40*24*time.Hour).UTC().Format(time.RFC3339),
		"bad from":           "/api/v1/lake/events?from=yesterday",
		"bad to":             "/api/v1/lake/events?to=tomorrow",
		"limit over 10000":   "/api/v1/lake/events?limit=10001",
		"bad limit":          "/api/v1/lake/events?limit=lots",
		"bad cursor":         "/api/v1/lake/events?cursor=%21%21",
		"bad device":         "/api/v1/lake/events?device_id=nope",
		"inverted":           "/api/v1/lake/events?from=2030-01-02T00:00:00Z&to=2030-01-01T00:00:00Z",
	} {
		if rec := f.do(t, http.MethodGet, target, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400: %s", name, rec.Code, rec.Body)
		}
	}
}

func TestLakeExportStreamsGzippedNDJSONAndIsAudited(t *testing.T) {
	f := newFixture(t)
	f.withLake(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/lake/export", nil)
	req.Header.Set("Authorization", "Bearer token-a")
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", got)
	}
	if got := rec.Header().Get("Content-Type"); got != lake.ContentType {
		t.Errorf("Content-Type = %q, want %q", got, lake.ContentType)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("Content-Disposition = %q, want an attachment", cd)
	}

	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("body is not gzip: %v", err)
	}
	lines := 0
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var r lake.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d: %v", lines, err)
		}
		if r.TenantID != f.tenantA.ID {
			t.Errorf("export carried a record of tenant %s", r.TenantID)
		}
		lines++
	}
	if lines != 2 {
		t.Errorf("exported %d records, want 2", lines)
	}

	if n := f.countAudit(t, "lake.exported"); n != 1 {
		t.Fatalf("%d lake.exported audit entries, want 1", n)
	}
	detail := f.lastAuditDetail(t, "lake.exported")
	if got, _ := detail["records"].(float64); int(got) != 2 {
		t.Errorf("audit says %v records, want 2", detail["records"])
	}

	// Without Accept-Encoding the body is plain NDJSON.
	plain := f.do(t, http.MethodGet, "/api/v1/lake/export", "token-a")
	if plain.Header().Get("Content-Encoding") != "" {
		t.Errorf("a client that did not ask for gzip got Content-Encoding %q", plain.Header().Get("Content-Encoding"))
	}
	if got := strings.Count(strings.TrimSpace(plain.Body.String()), "\n") + 1; got != 2 {
		t.Errorf("plain export has %d lines, want 2", got)
	}
}

func TestRetentionCarriesTheLakeWindow(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got, _ := retentionOf(t, decode(t, rec.Body))["lake_days"].(float64); int(got) != 365 {
		t.Errorf("default lake_days = %v, want 365", got)
	}

	// An old client that omits lake_days must not fail validation or reset it.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"event_days": 60, "reason": "test: shorten the window"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT without lake_days = %d: %s", rec.Code, rec.Body)
	}
	if got, _ := retentionOf(t, decode(t, rec.Body))["lake_days"].(float64); int(got) != 365 {
		t.Errorf("lake_days after an unrelated PUT = %v, want it kept at 365", got)
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"lake_days": 90, "reason": "test: shorten the window"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT lake_days = %d: %s", rec.Code, rec.Body)
	}
	if got, _ := retentionOf(t, decode(t, rec.Body))["lake_days"].(float64); int(got) != 90 {
		t.Errorf("lake_days = %v, want 90", got)
	}

	// Below the floor is refused with a readable sentence.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"lake_days": 5})
	if rec.Code != http.StatusBadRequest || !containsFold(rec.Body.String(), "log lake retention") {
		t.Errorf("lake_days 5 = %d %s, want 400 naming the log lake window", rec.Code, rec.Body)
	}
}
