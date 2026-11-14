package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Incident SLA timers and escalation -- docs/features/05-incident-response-risk.md's
// "Case management" gap: assignment already answered "who owns this"; this
// answers "by when" and "what happens if nobody acts".
//
// EscalateOverdueIncidents is system-scoped: it sweeps every tenant's
// incidents in one statement, the same as QuarantineStaleDevicesReturning. A test
// asserting its exact return count against the shared testDB (which every
// package test writes into, and which docs/Makefile explicitly support
// reusing as a long-lived local database across many separate test runs)
// would be counting other tests' leftover rows, not this test's own. Only
// the tests below that actually read that count need isolation from that --
// they share one scratch database (TestIncidentEscalation's subtests) rather
// than each paying for their own, since a fresh dedupe key and a
// system-scoped sweep that only ever touches `escalated_at is null` rows
// keeps them from interfering with each other. The two tests that only read
// a specific incident's own sla_due_at by id need no isolation at all and
// use the ordinary shared testDB, the same as every other store test.

func ingestForSLA(t *testing.T, db *store.DB, tenant store.Tenant, device store.Device, dedupeKey, severity string, occurredAt time.Time) uuid.UUID {
	t.Helper()
	result, err := db.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: occurredAt.Truncate(time.Microsecond),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      dedupeKey,
		Severity:       severity,
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 50, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}

func incidentByIDIn(t *testing.T, db *store.DB, tenant store.Tenant, id uuid.UUID) store.Incident {
	t.Helper()
	incidents, err := db.ListIncidents(context.Background(), tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	for _, inc := range incidents {
		if inc.ID == id {
			return inc
		}
	}
	t.Fatalf("incident %s not found", id)
	return store.Incident{}
}

func TestIncidentSLADueAtIsSetFromSeverityAtCreation(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "SLA-1")
	occurred := time.Now().Truncate(time.Microsecond)

	cases := []struct {
		severity string
		want     time.Duration
	}{
		{"high", 4 * time.Hour},
		{"medium", 24 * time.Hour},
		{"low", 5 * 24 * time.Hour},
	}
	for _, c := range cases {
		id := ingestForSLA(t, testDB, tenant, device, "sla-"+c.severity+"-"+uuid.NewString(), c.severity, occurred)
		inc := incidentByIDIn(t, testDB, tenant, id)
		if inc.SLADueAt == nil {
			t.Fatalf("%s severity: sla_due_at was not set", c.severity)
		}
		want := occurred.Add(c.want)
		if !inc.SLADueAt.Equal(want) {
			t.Errorf("%s severity: sla_due_at = %v, want %v (occurred + %v)",
				c.severity, inc.SLADueAt, want, c.want)
		}
	}
}

// TestUnknownSeverityGetsTheMediumWindow: correlateIncident defaults an empty
// severity to "medium" before deriving the SLA, the same default it has
// always applied to the severity column itself.
func TestUnknownSeverityGetsTheMediumWindow(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "SLA-2")
	occurred := time.Now().Truncate(time.Microsecond)

	id := ingestForSLA(t, testDB, tenant, device, "sla-unknown-"+uuid.NewString(), "", occurred)
	inc := incidentByIDIn(t, testDB, tenant, id)
	want := occurred.Add(24 * time.Hour)
	if inc.SLADueAt == nil || !inc.SLADueAt.Equal(want) {
		t.Errorf("sla_due_at = %v, want %v (the medium window)", inc.SLADueAt, want)
	}
}

// TestIncidentEscalation groups every test that reads EscalateOverdueIncidents'
// own aggregate return count under one shared scratch database (one
// NewIsolatedEnv, not five) -- see the file-level comment for why isolation
// is needed at all and why these subtests can safely share it.
func TestIncidentEscalation(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "incidentescalation")
	db := env.DB

	device := func(t *testing.T, tenant store.Tenant, machineID string) store.Device {
		t.Helper()
		d, err := db.EnrollDevice(context.Background(), store.Device{
			TenantID: tenant.ID, MachineID: machineID,
			Hostname: machineID + ".bank.example", OS: "windows",
		})
		if err != nil {
			t.Fatalf("enroll device: %v", err)
		}
		return d
	}

	// TestReopeningAResolvedIncidentResetsSLAAndClearsEscalation: a reopened
	// incident is a new investigation, not a continuation of the one whose SLA
	// already passed -- the same reasoning correlateIncident already applies
	// to status and resolution.
	t.Run("ReopeningResetsSLAAndClearsEscalation", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "SLA-3")
		dedupeKey := "sla-reopen-" + uuid.NewString()

		firstSeen := time.Now().Add(-10 * time.Hour).Truncate(time.Microsecond)
		id := ingestForSLA(t, db, tenant, dev, dedupeKey, "high", firstSeen)

		now := time.Now().Truncate(time.Microsecond)
		if escalated, err := db.EscalateOverdueIncidents(ctx, now); err != nil {
			t.Fatalf("escalate: %v", err)
		} else if len(escalated) != 1 {
			t.Fatalf("escalated %d incidents, want 1", len(escalated))
		}
		if inc := incidentByIDIn(t, db, tenant, id); inc.EscalatedAt == nil {
			t.Fatal("incident was not marked escalated before resolving it")
		}

		analyst, err := db.CreateUser(ctx, store.User{
			TenantID: tenant.ID, Email: "analyst@alpha.example", Role: "analyst",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
			t.Fatalf("resolve: %v", err)
		}

		reopenedAt := time.Now().Truncate(time.Microsecond)
		reopenedID := ingestForSLA(t, db, tenant, dev, dedupeKey, "medium", reopenedAt)
		if reopenedID != id {
			t.Fatalf("reopen produced a different incident id: %s vs %s", reopenedID, id)
		}

		inc := incidentByIDIn(t, db, tenant, id)
		if inc.Status != "new" {
			t.Errorf("status = %q, want new", inc.Status)
		}
		wantSLA := reopenedAt.Add(24 * time.Hour)
		if inc.SLADueAt == nil || !inc.SLADueAt.Equal(wantSLA) {
			t.Errorf("sla_due_at = %v, want %v — reopening did not restart the SLA clock", inc.SLADueAt, wantSLA)
		}
		if inc.EscalatedAt != nil {
			t.Errorf("escalated_at = %v, want nil — reopening did not clear the earlier escalation", *inc.EscalatedAt)
		}
	})

	t.Run("OnlyTouchesPastDueOpenIncidents", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "SLA-4")
		now := time.Now().Truncate(time.Microsecond)

		overdue := ingestForSLA(t, db, tenant, dev, "sla-overdue-"+uuid.NewString(), "high", now.Add(-10*time.Hour))
		notYetDue := ingestForSLA(t, db, tenant, dev, "sla-fresh-"+uuid.NewString(), "medium", now)

		escalated, err := db.EscalateOverdueIncidents(ctx, now)
		if err != nil {
			t.Fatalf("escalate: %v", err)
		}
		if len(escalated) != 1 {
			t.Fatalf("escalated %d incidents, want 1", len(escalated))
		}

		if inc := incidentByIDIn(t, db, tenant, overdue); inc.EscalatedAt == nil {
			t.Error("an incident 6 hours past its high-severity SLA was not escalated")
		}
		if inc := incidentByIDIn(t, db, tenant, notYetDue); inc.EscalatedAt != nil {
			t.Error("an incident well inside its SLA window was escalated")
		}
	})

	t.Run("IsIdempotent", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "SLA-5")
		now := time.Now().Truncate(time.Microsecond)

		id := ingestForSLA(t, db, tenant, dev, "sla-idempotent-"+uuid.NewString(), "high", now.Add(-10*time.Hour))

		if escalated, err := db.EscalateOverdueIncidents(ctx, now); err != nil {
			t.Fatalf("first escalate: %v", err)
		} else if len(escalated) != 1 {
			t.Fatalf("first escalate touched %d, want 1", len(escalated))
		}
		first := incidentByIDIn(t, db, tenant, id)
		if first.EscalatedAt == nil {
			t.Fatal("incident was not escalated")
		}

		later := now.Add(time.Minute)
		if escalated, err := db.EscalateOverdueIncidents(ctx, later); err != nil {
			t.Fatalf("second escalate: %v", err)
		} else if len(escalated) != 0 {
			t.Fatalf("second escalate touched %d rows, want 0 — escalation is not idempotent", len(escalated))
		}
		second := incidentByIDIn(t, db, tenant, id)
		if !second.EscalatedAt.Equal(*first.EscalatedAt) {
			t.Errorf("escalated_at moved from %v to %v on a rerun of the sweep", first.EscalatedAt, second.EscalatedAt)
		}
	})

	// TestEscalateOverdueIncidentsSkipsResolvedIncidents: a resolved incident
	// is closed, whatever its SLA says -- there is nobody left to escalate to
	// about work that is already done.
	t.Run("SkipsResolvedIncidents", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "SLA-6")
		now := time.Now().Truncate(time.Microsecond)

		id := ingestForSLA(t, db, tenant, dev, "sla-resolved-"+uuid.NewString(), "high", now.Add(-10*time.Hour))

		analyst, err := db.CreateUser(ctx, store.User{
			TenantID: tenant.ID, Email: "analyst2@alpha.example", Role: "analyst",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
			t.Fatalf("resolve: %v", err)
		}

		escalated, err := db.EscalateOverdueIncidents(ctx, now)
		if err != nil {
			t.Fatalf("escalate: %v", err)
		}
		if len(escalated) != 0 {
			t.Fatalf("escalated %d incidents, want 0 — a resolved incident was escalated", len(escalated))
		}
		if inc := incidentByIDIn(t, db, tenant, id); inc.EscalatedAt != nil {
			t.Error("a resolved, overdue incident was marked escalated")
		}
	})

	// TestResolveIncidentKeepsTheEscalationRecord: ResolveIncident does not
	// clear escalated_at, unlike sla_due_at and escalated_at on a reopen --
	// closing the investigation should not erase the fact that it once
	// breached its SLA.
	t.Run("ResolveKeepsTheEscalationRecord", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "SLA-7")
		now := time.Now().Truncate(time.Microsecond)

		id := ingestForSLA(t, db, tenant, dev, "sla-keep-"+uuid.NewString(), "high", now.Add(-10*time.Hour))
		if escalated, err := db.EscalateOverdueIncidents(ctx, now); err != nil {
			t.Fatalf("escalate: %v", err)
		} else if len(escalated) != 1 {
			t.Fatalf("escalated %d, want 1", len(escalated))
		}

		analyst, err := db.CreateUser(ctx, store.User{
			TenantID: tenant.ID, Email: "analyst3@alpha.example", Role: "analyst",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
			t.Fatalf("resolve: %v", err)
		}

		inc := incidentByIDIn(t, db, tenant, id)
		if inc.EscalatedAt == nil {
			t.Error("resolving the incident erased its escalation record")
		}
	})
}
