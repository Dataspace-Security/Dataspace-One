package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// TestConsoleAPIFailsClosedWhenStorageIsUnreachable is the console-API-tier
// half of docs/features/13-production-readiness-operations.md's "Failure-mode
// testing beyond concurrency". TestIngestFailsClosedWhenStorageIsUnreachable
// (internal/server/ingest/ingest_test.go) already proves the write path
// refuses cleanly when the database drops out from under it; that entry's
// own text named the read path through the console API as a distinct,
// uncovered case -- a different tier, a different failure shape (a query
// that errors, not a write that never confirms), and the one an analyst's
// dashboard actually depends on staying honest during an outage rather than
// quietly turning a database hiccup into "there is no history."
func TestConsoleAPIFailsClosedWhenStorageIsUnreachable(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "gamma-bank")
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "MACHINE-API-DOWN", Hostname: "laptop-api-down.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	if _, err := env.DB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().UTC(), Channel: "usb", Operation: "file_copy",
		Verdict: "allow", Enforced: false,
	}, nil); err != nil {
		t.Fatalf("seed event: %v", err)
	}

	// A throwaway pool onto the same database, never the shared one Start()
	// hands every other test in this binary -- closing that would take every
	// concurrently running test down with it. Same isolation
	// TestIngestFailsClosedWhenStorageIsUnreachable already relies on.
	unreachable, err := store.Open(context.Background(), store.Config{
		AppURL: env.AppURL, SystemURL: env.SystemURL, MaxConns: storetest.TestPoolCap(),
	})
	if err != nil {
		t.Fatalf("open throwaway pool: %v", err)
	}

	const token = "console-outage-token"
	principal := tenancy.Principal{
		UserID: uuid.New(), TenantID: tenant.ID,
		Email: "analyst@gamma.example", Role: "analyst",
	}
	server := api.New(unreachable, api.Options{
		Auth:    stubVerifier{token: principal},
		Metrics: metrics.New(),
	})

	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		return rec
	}

	// Prove it works before proving it fails: a server wired wrong would
	// otherwise "pass" this test by failing for the wrong reason.
	rec := get()
	if rec.Code != http.StatusOK {
		t.Fatalf("sanity check before the outage: status %d, body %s", rec.Code, rec.Body)
	}
	var before struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil {
		t.Fatalf("decode response before the outage: %v", err)
	}
	if len(before.Events) == 0 {
		t.Fatal("sanity check before the outage: no events came back for a seeded tenant")
	}

	unreachable.Close()

	rec = get()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/v1/events against a closed pool: status %d, want 500 (body %s)", rec.Code, rec.Body)
	}
	var after struct {
		Error  string `json:"error"`
		Events []any  `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &after); err != nil {
		t.Fatalf("decode error response: %v (body %s)", err, rec.Body)
	}
	if after.Error == "" {
		t.Error("a 500 with no error message gives the caller nothing to act on")
	}
	if after.Events != nil {
		t.Fatal("a storage outage produced a 200-shaped events array -- an analyst would read that as an empty fleet, not an outage")
	}
}
