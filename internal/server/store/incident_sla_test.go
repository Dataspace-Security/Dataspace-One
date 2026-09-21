package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
	"github.com/google/uuid"
)

// Incident SLA timers and escalation -- docs/features/05-incident-response-risk.md's
// "Case management" gap: assignment already answered "who owns this"; this
// answers "by when" and "what happens if nobody acts".
//
// EscalateOverdueIncidents is system-scoped: it sweeps every tenant's
// incidents in one statement, the same as QuarantineStaleDevices. A test
// asserting its exact return count against the shared testDB (which every
// package test writes into, and which docs/Makefile explicitly support
// reusing as a long-lived local database across many separate test runs)
// would be counting other tests' leftover rows, not this test's own -- so
// every test here that reads the sweep's own return value gets its own
// scratch database instead, the same isolation events_index_test.go and
// fleet_test.go already use for a comparably global assertion.

type slaEnv struct {
	env *storetest.Env
	db  *store.DB
}

func slaFixture(t *testing.T) *slaEnv {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "incidentsla")
	return &slaEnv{env: env, db: env.DB}
}

func (s *slaEnv) device(t *testing.T, tenant store.Tenant, machineID string) store.Device {
	t.Helper()
	d, err := s.db.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: machineID,
		Hostname: machineID + ".bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	return d
}

// ingestForSLA opens (or reopens, on a repeated dedupeKey) an incident at a
// chosen severity and occurred time, and returns its id. Truncated to
// microseconds up front so arithmetic on it still matches exactly after a
// round trip through timestamptz, which stores no finer than that.
func (s *slaEnv) ingestForSLA(t *testing.T, tenant store.Tenant, device store.Device, dedupeKey, severity string, occurredAt time.Time) uuid.UUID {
	t.Helper()
	result, err := s.db.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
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

func (s *slaEnv) incidentByID(t *testing.T, tenant store.Tenant, id uuid.UUID) store.Incident {
	t.Helper()
	incidents, err := s.db.ListIncidents(context.Background(), tenant.ID, "", 0)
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
	s := slaFixture(t)
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-1")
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
		id := s.ingestForSLA(t, tenant, device, "sla-"+c.severity+"-"+uuid.NewString(), c.severity, occurred)
		inc := s.incidentByID(t, tenant, id)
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
	s := slaFixture(t)
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-2")
	occurred := time.Now().Truncate(time.Microsecond)

	id := s.ingestForSLA(t, tenant, device, "sla-unknown-"+uuid.NewString(), "", occurred)
	inc := s.incidentByID(t, tenant, id)
	want := occurred.Add(24 * time.Hour)
	if inc.SLADueAt == nil || !inc.SLADueAt.Equal(want) {
		t.Errorf("sla_due_at = %v, want %v (the medium window)", inc.SLADueAt, want)
	}
}

// TestReopeningAResolvedIncidentResetsSLAAndClearsEscalation: a reopened
// incident is a new investigation, not a continuation of the one whose SLA
// already passed -- the same reasoning correlateIncident already applies to
// status and resolution.
func TestReopeningAResolvedIncidentResetsSLAAndClearsEscalation(t *testing.T) {
	s := slaFixture(t)
	ctx := context.Background()
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-3")
	dedupeKey := "sla-reopen-" + uuid.NewString()

	firstSeen := time.Now().Add(-10 * time.Hour).Truncate(time.Microsecond)
	id := s.ingestForSLA(t, tenant, device, dedupeKey, "high", firstSeen)

	now := time.Now().Truncate(time.Microsecond)
	if n, err := s.db.EscalateOverdueIncidents(ctx, now); err != nil {
		t.Fatalf("escalate: %v", err)
	} else if n != 1 {
		t.Fatalf("escalated %d incidents, want 1", n)
	}
	if inc := s.incidentByID(t, tenant, id); inc.EscalatedAt == nil {
		t.Fatal("incident was not marked escalated before resolving it")
	}

	analyst, err := s.db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "analyst@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := s.db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	reopenedAt := time.Now().Truncate(time.Microsecond)
	reopenedID := s.ingestForSLA(t, tenant, device, dedupeKey, "medium", reopenedAt)
	if reopenedID != id {
		t.Fatalf("reopen produced a different incident id: %s vs %s", reopenedID, id)
	}

	inc := s.incidentByID(t, tenant, id)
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
}

func TestEscalateOverdueIncidentsOnlyTouchesPastDueOpenIncidents(t *testing.T) {
	s := slaFixture(t)
	ctx := context.Background()
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-4")
	now := time.Now().Truncate(time.Microsecond)

	overdue := s.ingestForSLA(t, tenant, device, "sla-overdue-"+uuid.NewString(), "high", now.Add(-10*time.Hour))
	notYetDue := s.ingestForSLA(t, tenant, device, "sla-fresh-"+uuid.NewString(), "medium", now)

	n, err := s.db.EscalateOverdueIncidents(ctx, now)
	if err != nil {
		t.Fatalf("escalate: %v", err)
	}
	if n != 1 {
		t.Fatalf("escalated %d incidents, want 1", n)
	}

	if inc := s.incidentByID(t, tenant, overdue); inc.EscalatedAt == nil {
		t.Error("an incident 6 hours past its high-severity SLA was not escalated")
	}
	if inc := s.incidentByID(t, tenant, notYetDue); inc.EscalatedAt != nil {
		t.Error("an incident well inside its SLA window was escalated")
	}
}

func TestEscalateOverdueIncidentsIsIdempotent(t *testing.T) {
	s := slaFixture(t)
	ctx := context.Background()
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-5")
	now := time.Now().Truncate(time.Microsecond)

	id := s.ingestForSLA(t, tenant, device, "sla-idempotent-"+uuid.NewString(), "high", now.Add(-10*time.Hour))

	if n, err := s.db.EscalateOverdueIncidents(ctx, now); err != nil {
		t.Fatalf("first escalate: %v", err)
	} else if n != 1 {
		t.Fatalf("first escalate touched %d, want 1", n)
	}
	first := s.incidentByID(t, tenant, id)
	if first.EscalatedAt == nil {
		t.Fatal("incident was not escalated")
	}

	later := now.Add(time.Minute)
	if n, err := s.db.EscalateOverdueIncidents(ctx, later); err != nil {
		t.Fatalf("second escalate: %v", err)
	} else if n != 0 {
		t.Fatalf("second escalate touched %d rows, want 0 — escalation is not idempotent", n)
	}
	second := s.incidentByID(t, tenant, id)
	if !second.EscalatedAt.Equal(*first.EscalatedAt) {
		t.Errorf("escalated_at moved from %v to %v on a rerun of the sweep", first.EscalatedAt, second.EscalatedAt)
	}
}

// TestEscalateOverdueIncidentsSkipsResolvedIncidents: a resolved incident is
// closed, whatever its SLA says -- there is nobody left to escalate to about
// work that is already done.
func TestEscalateOverdueIncidentsSkipsResolvedIncidents(t *testing.T) {
	s := slaFixture(t)
	ctx := context.Background()
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-6")
	now := time.Now().Truncate(time.Microsecond)

	id := s.ingestForSLA(t, tenant, device, "sla-resolved-"+uuid.NewString(), "high", now.Add(-10*time.Hour))

	analyst, err := s.db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "analyst2@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := s.db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	n, err := s.db.EscalateOverdueIncidents(ctx, now)
	if err != nil {
		t.Fatalf("escalate: %v", err)
	}
	if n != 0 {
		t.Fatalf("escalated %d incidents, want 0 — a resolved incident was escalated", n)
	}
	if inc := s.incidentByID(t, tenant, id); inc.EscalatedAt != nil {
		t.Error("a resolved, overdue incident was marked escalated")
	}
}

// TestResolveIncidentKeepsTheEscalationRecord: ResolveIncident does not clear
// escalated_at, unlike sla_due_at and escalated_at on a reopen -- closing the
// investigation should not erase the fact that it once breached its SLA.
func TestResolveIncidentKeepsTheEscalationRecord(t *testing.T) {
	s := slaFixture(t)
	ctx := context.Background()
	tenant := s.env.NewTenant(t, "alpha")
	device := s.device(t, tenant, "SLA-7")
	now := time.Now().Truncate(time.Microsecond)

	id := s.ingestForSLA(t, tenant, device, "sla-keep-"+uuid.NewString(), "high", now.Add(-10*time.Hour))
	if n, err := s.db.EscalateOverdueIncidents(ctx, now); err != nil {
		t.Fatalf("escalate: %v", err)
	} else if n != 1 {
		t.Fatalf("escalated %d, want 1", n)
	}

	analyst, err := s.db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "analyst3@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := s.db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	inc := s.incidentByID(t, tenant, id)
	if inc.EscalatedAt == nil {
		t.Error("resolving the incident erased its escalation record")
	}
}
