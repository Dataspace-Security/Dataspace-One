package maintenance

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// One pass of the DLP follow-up sweep: an owner past their deadline is
// escalated once, and today's unusual printing becomes one indicator to
// review (and only one, however often the sweep runs).
func TestDLPFollowUpEscalatesAndDetectsOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "sweep-"+uuid.NewString()[:8])
	dev, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "m-" + uuid.NewString(), Hostname: "h", OS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.UpsertFindings(ctx, tenant.ID, "g1", []store.IncomingFinding{{
		DeviceID: dev.ID, Path: "/home/priya/pan.csv", Label: "RESTRICTED",
		Matches: json.RawMessage(`{"pan": 2}`), Datasets: json.RawMessage(`[]`),
	}}); err != nil {
		t.Fatal(err)
	}
	findings, err := env.DB.ListFindings(ctx, tenant.ID, store.FindingFilter{})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings: %v", err)
	}
	task, _, err := env.DB.CreateCleanupTask(ctx, tenant.ID, findings[0], store.CleanupEncrypt, "priya", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.SetCleanupDeadline(ctx, tenant.ID, task.ID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		if _, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: dev.ID, OccurredAt: time.Now().Truncate(time.Microsecond),
			Channel: "print", Operation: "print_job", ActorUser: "priya", Verdict: "allow",
			Matches: json.RawMessage(`{}`), DedupeKey: uuid.NewString(),
		}, func(int) (int, json.RawMessage) { return 0, nil }); err != nil {
			t.Fatal(err)
		}
	}
	// The device checked in just now, as its heartbeat would record: that is
	// what puts the tenant in the detector's pass.
	if _, err := env.AdminConn(t).Exec(ctx, `update devices set last_seen_at = now() where id = $1`, dev.ID); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	for pass := 0; pass < 2; pass++ {
		if err := DLPFollowUpOnce(ctx, env.DB, nil, log, time.Now()); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}
	got, err := env.DB.GetCleanupTask(ctx, tenant.ID, task.ID)
	if err != nil || got.EscalatedAt == nil {
		t.Fatalf("task = %+v, %v", got, err)
	}
	anomalies, err := env.DB.ListAnomalies(ctx, tenant.ID, "open", 10)
	if err != nil || len(anomalies) != 1 || anomalies[0].Detector != "printing" || anomalies[0].Observed != 25 {
		t.Fatalf("anomalies = %+v, %v", anomalies, err)
	}
}
