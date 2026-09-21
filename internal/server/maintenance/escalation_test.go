package maintenance

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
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
// split fleet_test.go already draws for RunFleetGauges/publishFleetGauges --
// and, since the escalation sweep now emails whoever an overdue incident is
// assigned to, the proof that it does that and only that: no email for an
// unassigned incident, one for an assigned one, and a nil mailer (the "no
// SMTP relay configured" state every optional service in this codebase
// already uses) never panics.

// stubMailer stands in for an SMTP relay: it records what would have been
// sent instead of putting anything on a real network, the same reason
// internal/server/api's own stubMailer stands in for one in that package's
// tests -- a second copy rather than an export, since a test-only type has
// no business in either package's real API.
type stubMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	To, Subject, Body string
}

func (m *stubMailer) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{To: to, Subject: subject, Body: body})
	return nil
}

// seedOverdueIncident ingests one high-severity event ten hours in the past
// -- a four-hour SLA already passed -- and returns the incident it opened.
func seedOverdueIncident(t *testing.T, env *storetest.Env, tenant store.Tenant, machineID string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: machineID, Hostname: machineID + ".bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	result, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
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
	return *result.IncidentID
}

func TestEscalationSweepMarksOverdueIncidentsAndRecordsTheWorkerMetric(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationsweep")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-1")

	// No mailer configured -- the "no SMTP relay" state every optional
	// service in this codebase already uses -- must not stop the sweep
	// itself from marking the incident.
	escalationSweepOnce(ctx, db, log, reg, nil, "")

	incidents, err := db.ListIncidents(ctx, tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	var found bool
	for _, inc := range incidents {
		if inc.ID != incidentID {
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

func TestEscalationSweepEmailsTheAssignee(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationemail")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-email")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-2")

	analyst, err := db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "owner@alpha-escalation-email.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.AssignIncident(ctx, tenant.ID, incidentID, &analyst.ID); err != nil {
		t.Fatalf("assign: %v", err)
	}

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "https://dlp.alpha.example")

	if got := len(mail.sent); got != 1 {
		t.Fatalf("sent %d email(s), want exactly 1: %v", got, mail.sent)
	}
	m := mail.sent[0]
	if m.To != analyst.Email {
		t.Errorf("sent to %q, want the assignee %q", m.To, analyst.Email)
	}
	if !strings.Contains(m.Subject, "high") {
		t.Errorf("subject %q does not name the severity", m.Subject)
	}
	if !strings.Contains(m.Body, incidentID.String()) {
		t.Errorf("body does not name the incident id: %s", m.Body)
	}
	if !strings.Contains(m.Body, "https://dlp.alpha.example/incidents") {
		t.Errorf("body does not carry a link back into the console: %s", m.Body)
	}
}

// A nil mailer must not panic even when the escalated incident has someone
// to email -- the other nil-mailer test above only proves this for an
// unassigned incident, where the AssignedEmail=="" check alone would have
// masked a missing "mail == nil" guard.
func TestEscalationSweepWithAnAssignedIncidentAndNoMailerConfigured(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationnilmailer")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-nilmailer")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-4")

	analyst, err := db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "owner@alpha-escalation-nilmailer.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.AssignIncident(ctx, tenant.ID, incidentID, &analyst.ID); err != nil {
		t.Fatalf("assign: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "")

	incidents, err := db.ListIncidents(ctx, tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	for _, inc := range incidents {
		if inc.ID == incidentID && inc.EscalatedAt == nil {
			t.Error("an assigned incident should still be escalated when no mailer is configured")
		}
	}
}

func TestEscalationSweepSendsNoEmailWhenUnassigned(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationnoemail")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-noemail")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-3")

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "")

	if got := len(mail.sent); got != 0 {
		t.Errorf("sent %d email(s) for an unassigned incident, want 0: %v", got, mail.sent)
	}

	// The escalation itself must still have happened -- there is simply
	// nobody to email about it yet.
	incidents, err := db.ListIncidents(ctx, tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	for _, inc := range incidents {
		if inc.ID == incidentID && inc.EscalatedAt == nil {
			t.Error("an unassigned incident should still be escalated, only not emailed")
		}
	}
}
