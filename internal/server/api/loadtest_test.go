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

// BenchmarkConsoleEventsList is the console-API-tier half of
// docs/features/13-production-readiness-operations.md's "Documented
// capacity and load-test results" -- BenchmarkIngestThroughput
// (internal/server/ingest/loadtest_test.go) measured the ingest tier but
// named its own gap explicitly: no HTTP handler, no auth middleware, no
// JSON encoding in that measured path. This one puts all three back in:
// concurrent requests through the real *api.Server, the real bearer-token
// middleware, and the real handleListEvents JSON response, against a real
// Postgres seeded with a realistic page's worth of history.
//
// Run it with `make loadtest`.
func BenchmarkConsoleEventsList(b *testing.B) {
	env := storetest.Start(b)
	tenant := env.NewTenant(b, "loadtest-console-bank")
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "LOADTEST-CONSOLE-1",
		Hostname: "loadtest-console-1.bank.example", OS: "windows",
	})
	if err != nil {
		b.Fatalf("enroll device: %v", err)
	}

	// A page of history to actually read back, not an empty table -- the
	// query this benchmark measures is the one an analyst's dashboard runs
	// on a fleet that has been reporting for a while.
	const seedEvents = 500
	for i := 0; i < seedEvents; i++ {
		_, err := env.DB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: device.ID,
			OccurredAt: time.Now().Add(-time.Duration(seedEvents-i) * time.Minute),
			Channel:    "usb", Operation: "file_copy",
			Verdict: "allow", Enforced: false,
		}, nil)
		if err != nil {
			b.Fatalf("seed event %d: %v", i, err)
		}
	}

	const token = "loadtest-token"
	principal := tenancy.Principal{
		UserID: uuid.New(), TenantID: tenant.ID,
		Email: "loadtest@bank.example", Role: "analyst",
	}
	server := api.New(env.DB, api.Options{
		Auth:    stubVerifier{token: principal},
		Metrics: metrics.New(),
	})

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("GET /api/v1/events: status %d: %s", rec.Code, rec.Body.String())
			}
			var body struct {
				Events []json.RawMessage `json:"events"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				b.Fatalf("decode response: %v", err)
			}
			if len(body.Events) == 0 {
				b.Fatal("page came back empty against a seeded tenant")
			}
		}
	})
	b.StopTimer()

	if elapsed := b.Elapsed(); elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed.Seconds(), "requests/sec")
	}
}
