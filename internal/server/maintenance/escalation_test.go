package maintenance

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/metrics"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
	"github.com/google/uuid"
)

// The escalation sweep, against a real database.
//
// The store-level tests in internal/server/store/incident_sla_test.go prove
// EscalateOverdueIncidents' own SQL is correct; this file is the thinner
// proof that the worker loop actually calls it and reports through, the same
// split fleet_test.go already draws for RunFleetGauges/publishFleetGauges.
func TestEscalationSweepMarksOverdueIncidentsAndRecordsTheWorkerMetric(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationsweep")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation")
	device, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "ESC-1", Hostname: "esc-1.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	// High severity, occurred ten hours ago: a four-hour SLA already passed.
	result, err := db.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().Add(-10 * time.Hour),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      "escalation-sweep-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}

	escalationSweepOnce(ctx, db, log, reg)

	incidents, err := db.ListIncidents(ctx, tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	var found bool
	for _, inc := range incidents {
		if inc.ID != *result.IncidentID {
			continue
		}
		found = true
		if inc.EscalatedAt == nil {
			t.Error("the sweep ran but did not escalate an incident ten hours past its SLA")
		}
	}
	if !found {
		t.Fatal("seeded incident not found after the sweep")
	}

	out := reg.Render()
	if !strings.Contains(out, `dlp_worker_runs_total{worker="escalation"} 1`) {
		t.Errorf("escalation sweep did not record a worker run:\n%s", out)
	}
	if strings.Contains(out, `dlp_worker_errors_total{worker="escalation"}`) {
		t.Errorf("escalation sweep recorded an error on a clean run:\n%s", out)
	}
}
