package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// BenchmarkIngestThroughput answers
// docs/features/13-production-readiness-operations.md's "Documented capacity
// and load-test results" gap for the ingest tier specifically: how many
// events per second one replica can drive into this schema against a real
// Postgres, under concurrent load -- a number from `go test -bench`, not a
// guess.
//
// Batches of 100 events match docs/AGENT_PROTOCOL.md §2's own batching (100
// events or 1 MB, whichever comes first): this measures the shape of load
// the ingest tier actually receives, not a synthetic one-event-at-a-time
// rate no real agent sends.
//
// Run it with `make loadtest`. Not a substitute for a capacity exercise
// against production-shaped hardware and a tuned Postgres -- see
// docs/features/13-production-readiness-operations.md's own caveats on what
// this does and does not establish -- but a real, reproducible floor rather
// than no number at all.
func BenchmarkIngestThroughput(b *testing.B) {
	env := storetest.Start(b)
	tenant := env.NewTenant(b, "loadtest-bank")
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "LOADTEST-1", Hostname: "loadtest-1.bank.example", OS: "windows",
	})
	if err != nil {
		b.Fatalf("enroll device: %v", err)
	}
	dev := tenancy.Device{TenantID: tenant.ID, DeviceID: device.ID}

	svc := ingest.New(env.DB, func() time.Time { return time.Now().UTC() }, metrics.New())
	// The per-tenant ingest throttle exists to bound a noisy tenant sharing a
	// database with everyone else, not to cap what a benchmark measures one
	// tenant's own replica doing -- raised, not removed, so the throttle's
	// own machinery (one atomic upsert per batch) stays on the measured path.
	svc.SetIngestRateLimit(time.Minute, 100_000_000)

	const batchSize = 100

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			events := make([]protocol.Event, batchSize)
			for i := range events {
				events[i] = loadtestEvent(uuid.NewString())
			}
			ack, err := svc.Ingest(context.Background(), dev, protocol.EventBatch{Events: events})
			if err != nil {
				b.Fatalf("ingest: %v", err)
			}
			if len(ack.Accepted) != batchSize {
				b.Fatalf("accepted %d of %d events in a batch", len(ack.Accepted), batchSize)
			}
		}
	})
	b.StopTimer()

	if elapsed := b.Elapsed(); elapsed > 0 {
		b.ReportMetric(float64(b.N*batchSize)/elapsed.Seconds(), "events/sec")
	}
}

func loadtestEvent(id string) protocol.Event {
	return protocol.Event{
		Schema: protocol.Schema, EventID: id, OccurredAt: time.Now().UTC(),
		Channel: "usb", Operation: "file_copy",
		Actor:       protocol.Actor{User: "loadtest@bank.example", Process: "explorer.exe"},
		Object:      protocol.Object{Path: `C:\Users\loadtest\Documents\file.txt`, Size: 1024, SHA256: "9f2b"},
		Destination: protocol.Destination{Kind: "removable", Serial: "4C530001", Volume: "E:"},
		Verdict:     protocol.VerdictSummary{Action: "allow", Enforced: false},
		Agent:       protocol.AgentInfo{Version: "1.0.0", Mode: "enforce"},
	}
}
