package maintenance

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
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
	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPublic, nil)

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
	if !strings.Contains(out, `dssone_worker_runs_total{worker="escalation"} 1`) {
		t.Errorf("escalation sweep did not record a worker run:\n%s", out)
	}
	if strings.Contains(out, `dssone_worker_errors_total{worker="escalation"}`) {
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
	escalationSweepOnce(ctx, db, log, reg, mail, "https://dlp.alpha.example", nil, siem.ReachPublic, nil)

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

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPublic, nil)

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
	escalationSweepOnce(ctx, db, log, reg, mail, "", nil, siem.ReachPublic, nil)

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

// --- Escalation contacts: the SOAR-playbooks gap's "auto-notify beyond the
// assignee" slice, docs/features/05-incident-response-risk.md's own comment
// named this as unbuilt. 0046_escalation_contacts.sql's own store-level
// tests (internal/server/store/escalation_contacts_test.go) prove
// EscalationContacts/SetEscalationContacts round-trip correctly; this file
// is the thinner proof the sweep actually emails them. ---

func TestEscalationSweepNotifiesConfiguredContactsOnSLABreach(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationcontacts")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-contacts")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-CONTACTS-1")

	if err := db.SetEscalationContacts(ctx, tenant.ID,
		[]string{"oncall@alpha-escalation-contacts.example", "manager@alpha-escalation-contacts.example"}); err != nil {
		t.Fatalf("set escalation contacts: %v", err)
	}

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "https://dlp.alpha.example", nil, siem.ReachPublic, nil)

	if got := len(mail.sent); got != 2 {
		t.Fatalf("sent %d email(s) for an unassigned incident with two contacts configured, want 2: %v", got, mail.sent)
	}
	to := map[string]bool{}
	for _, m := range mail.sent {
		to[m.To] = true
		if !strings.Contains(m.Body, incidentID.String()) {
			t.Errorf("contact email body does not name the incident id: %s", m.Body)
		}
	}
	if !to["oncall@alpha-escalation-contacts.example"] || !to["manager@alpha-escalation-contacts.example"] {
		t.Errorf("sent to %v, want both configured contacts", to)
	}
}

// TestEscalationSweepEmailsBothTheAssigneeAndContacts proves the two
// recipients compose rather than one replacing the other -- the assignee
// still gets their own notice, and every configured contact gets a copy on
// top of it.
func TestEscalationSweepEmailsBothTheAssigneeAndContacts(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationbothrecipients")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-both-recipients")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-CONTACTS-2")

	analyst, err := db.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "owner@alpha-escalation-both-recipients.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.AssignIncident(ctx, tenant.ID, incidentID, &analyst.ID); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if err := db.SetEscalationContacts(ctx, tenant.ID,
		[]string{"oncall@alpha-escalation-both-recipients.example"}); err != nil {
		t.Fatalf("set escalation contacts: %v", err)
	}

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "", nil, siem.ReachPublic, nil)

	if got := len(mail.sent); got != 2 {
		t.Fatalf("sent %d email(s), want 2 (assignee + one contact): %v", got, mail.sent)
	}
	to := map[string]bool{}
	for _, m := range mail.sent {
		to[m.To] = true
	}
	if !to[analyst.Email] {
		t.Errorf("the assignee %q did not receive their own notice: %v", analyst.Email, to)
	}
	if !to["oncall@alpha-escalation-both-recipients.example"] {
		t.Errorf("the configured contact did not receive a notice: %v", to)
	}
}

// TestEscalationSweepWithContactsConfiguredAndNoMailerDoesNotPanic -- the
// same nil-mailer discipline every other optional notification in this
// sweep already proves for itself.
func TestEscalationSweepWithContactsConfiguredAndNoMailerDoesNotPanic(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationcontactsnilmailer")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-contacts-nilmailer")
	seedOverdueIncident(t, env, tenant, "ESC-CONTACTS-3")

	if err := db.SetEscalationContacts(ctx, tenant.ID,
		[]string{"oncall@alpha-escalation-contacts-nilmailer.example"}); err != nil {
		t.Fatalf("set escalation contacts: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPublic, nil)
}

// --- Auto-filed tickets: the first SOAR-playbook slice
// docs/features/05-incident-response-risk.md's own gap names -- riding this
// sweep's exactly-once escalation event rather than a new rules engine. ---

func TestEscalationSweepAutoFilesATicketToAnOptedInDestination(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationautofile")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-autofile")
	incidentID := seedOverdueIncident(t, env, tenant, "ESC-5")

	hit := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		hit <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "auto-jira", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	select {
	case payload := <-hit:
		ticket, _ := payload["ticket"].(map[string]any)
		if ticket == nil {
			t.Fatal("the delivered payload carried no ticket field")
		}
		if ticket["incident_id"] != incidentID.String() {
			t.Errorf("delivered incident_id = %v, want %s", ticket["incident_id"], incidentID)
		}
		if ticket["requested_by"] != "system:escalation-sweep" {
			t.Errorf("requested_by = %v, want system:escalation-sweep", ticket["requested_by"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the auto-file destination was never called")
	}

	dests, err := db.ListTicketingDestinations(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list destinations: %v", err)
	}
	if len(dests) != 1 || dests[0].TicketsCreated != 1 {
		t.Errorf("tickets_created after one auto-filed ticket = %+v, want 1", dests)
	}
}

func TestEscalationSweepDoesNotAutoFileToADestinationWithoutTheFlag(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationnoautofile")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-noautofile")
	seedOverdueIncident(t, env, tenant, "ESC-6")

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// AutoFileTicket left at its zero value: false.
	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "manual-jira", URL: srv.URL, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	// Give any wrongly-fired request a moment to land before asserting its
	// absence.
	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("a destination without auto_file_ticket received an auto-filed ticket")
	}
}

func TestEscalationSweepAutoFileFailsClosedWithNoSealerConfigured(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationautofilesealed")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-autofile-sealed")
	seedOverdueIncident(t, env, tenant, "ESC-7")

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// A destination with a signed secret, sealed by a real sealer at
	// configure time -- the sweep itself gets none, standing in for a
	// replica running without DLP_CA_KEK set.
	key := make([]byte, 32)
	sealer, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatalf("build sealer: %v", err)
	}
	sealed, err := sealer.Seal(ctx, []byte("s3cr3t"))
	if err != nil {
		t.Fatalf("seal secret: %v", err)
	}
	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "signed-jira", URL: srv.URL, Enabled: true,
		AutoFileTicket: true, SecretSealed: sealed,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	// sealer: nil -- the sweep must refuse to unseal rather than send unsigned.
	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("the webhook receiver was called -- a ticket went out unsigned instead of being refused")
	}

	dests, err := db.ListTicketingDestinations(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list destinations: %v", err)
	}
	if len(dests) != 1 || dests[0].TicketsCreated != 0 {
		t.Errorf("tickets_created = %+v, want 0 -- nothing should have been recorded as sent", dests)
	}
}

// A workspace whose plan no longer includes ticketing (a downgrade, or a
// trial of Starter) keeps its destination but nothing is auto-filed to it.
func TestEscalationSweepDoesNotAutoFileWhenThePlanExcludesTicketing(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "escalationplanticket")
	db := env.DB
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-escalation-plan")
	seedOverdueIncident(t, env, tenant, "ESC-PLAN")

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	TicketingPlanAllows = func(_ context.Context, id uuid.UUID) bool { return id != tenant.ID }
	t.Cleanup(func() { TicketingPlanAllows = nil })

	escalationSweepOnce(ctx, db, slog.New(slog.DiscardHandler), metrics.New(), nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("a ticket was auto-filed for a workspace whose plan does not include ticketing")
	}
}
