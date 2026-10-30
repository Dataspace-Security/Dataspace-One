package maintenance

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The risk-score-crossing-a-threshold trigger for the SOAR-playbooks gap
// (docs/features/05-incident-response-risk.md) -- the second trigger, next
// to SLA breach, for the one action this product already takes: file a
// ticket. The store-level tests in
// internal/server/store/risk_ticket_threshold_test.go prove
// MarkRiskThresholdBreached's own SQL; this file is the thinner proof the
// worker loop actually calls it and reaches the same ticketing path SLA
// breach already uses, the same split escalation_test.go already draws for
// EscalateOverdueIncidents.

// seedIncidentWithRiskScore ingests one event that opens an incident with
// the given risk score, occurring now rather than in the past -- unlike
// seedOverdueIncident, this deliberately does not also breach the SLA
// window, so a test using it exercises only the risk-threshold trigger,
// not both at once.
func seedIncidentWithRiskScore(t *testing.T, env *storetest.Env, tenant store.Tenant, machineID string, riskScore int) uuid.UUID {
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
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      "risk-threshold-sweep-" + uuid.NewString(),
		Severity:       "low", // low severity, far SLA window -- isolates the risk trigger
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return riskScore, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}

func TestRiskBreachedAutoFilesATicketWhenThresholdIsConfigured(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachautofile")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-autofile")
	seventy := 70
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &seventy); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	incidentID := seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-1", 90)

	hit := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		hit <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "risk-jira", URL: srv.URL, Enabled: true, AutoFileTicket: true,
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
	case <-time.After(5 * time.Second):
		t.Fatal("the auto-file destination was never called for the risk-threshold breach")
	}

	incidents, err := db.ListIncidents(ctx, tenant.ID, "", 0)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	found := false
	for _, inc := range incidents {
		if inc.ID == incidentID {
			found = true
			if inc.RiskThresholdBreachedAt == nil {
				t.Error("risk_threshold_breached_at was not set after the sweep filed a ticket")
			}
		}
	}
	if !found {
		t.Fatal("seeded incident not found")
	}
}

// TestRiskBreachedNotifiesConfiguredContacts: the risk-threshold trigger's
// own half of the escalation-contacts gap -- it has no per-incident
// assignee to fall back on, so a tenant-configured contact is the only
// recipient riskBreached can ever notify.
func TestRiskBreachedNotifiesConfiguredContacts(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachcontacts")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-contacts")
	seventy := 70
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &seventy); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	if err := db.SetEscalationContacts(ctx, tenant.ID, []string{"oncall@alpha-risk-contacts.example"}); err != nil {
		t.Fatalf("set escalation contacts: %v", err)
	}
	incidentID := seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-CONTACTS-1", 90)

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "https://dlp.alpha.example", nil, siem.ReachPrivate, nil)

	if got := len(mail.sent); got != 1 {
		t.Fatalf("sent %d email(s), want exactly 1: %v", got, mail.sent)
	}
	m := mail.sent[0]
	if m.To != "oncall@alpha-risk-contacts.example" {
		t.Errorf("sent to %q, want the configured contact", m.To)
	}
	if !strings.Contains(m.Subject, "Risk threshold") {
		t.Errorf("subject %q does not name the trigger", m.Subject)
	}
	if !strings.Contains(m.Body, incidentID.String()) {
		t.Errorf("body does not name the incident id: %s", m.Body)
	}
}

// TestRiskBreachedSendsNoEmailWithNoContactsConfigured: the common case,
// proven so the loop above is not the only thing standing between this
// trigger and a nil-pointer surprise when EscalationContacts returns an
// empty slice.
func TestRiskBreachedSendsNoEmailWithNoContactsConfigured(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachnocontacts")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-nocontacts")
	seventy := 70
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &seventy); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-CONTACTS-2", 90)

	mail := &stubMailer{}
	escalationSweepOnce(ctx, db, log, reg, mail, "", nil, siem.ReachPrivate, nil)

	if got := len(mail.sent); got != 0 {
		t.Errorf("sent %d email(s) with no contacts configured, want 0: %v", got, mail.sent)
	}
}

func TestRiskBreachedDoesNotFireBelowTheConfiguredThreshold(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachbelow")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-below")
	seventy := 70
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &seventy); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-2", 50)

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "risk-jira-below", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("a ticket was filed for an incident below the configured risk threshold")
	}
}

func TestRiskBreachedDoesNotFireWithoutAConfiguredThreshold(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachunconfigured")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-unconfigured") // no threshold set
	seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-3", 100)

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "risk-jira-unconfigured", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("a ticket was filed for a tenant with no risk_ticket_threshold configured")
	}
}

// TestRiskBreachedFiresOnceAcrossRepeatedSweeps -- the exactly-once
// property MarkRiskThresholdBreached's own idempotency guard exists for,
// proven here at the level a real deployment actually runs at: the sweep
// firing on its own interval, not a single direct store call.
func TestRiskBreachedFiresOnceAcrossRepeatedSweeps(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachonce")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-once")
	fifty := 50
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-4", 90)

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "risk-jira-once", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)
	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)
	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hits != 1 {
		t.Errorf("webhook was hit %d times across three sweeps, want exactly 1", hits)
	}
}

func TestRiskBreachedFailsClosedWithNoSealerConfigured(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachsealed")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-sealed")
	fifty := 50
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
		t.Fatalf("set threshold: %v", err)
	}
	seedIncidentWithRiskScore(t, env, tenant, "RISKSWEEP-5", 90)

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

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
		TenantID: tenant.ID, Name: "risk-jira-sealed", URL: srv.URL, Enabled: true,
		AutoFileTicket: true, SecretSealed: sealed,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	// sealer: nil -- the sweep must refuse to unseal rather than send unsigned.
	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(200 * time.Millisecond)
	if hit {
		t.Error("the webhook receiver was called -- a risk-threshold ticket went out unsigned instead of being refused")
	}
}

// TestAnIncidentThatBreachesBothTriggersInOnePassStillGetsExactlyOneTicket
// is a code-review finding, not a speculative edge case: an incident
// overdue on its SLA and already above its tenant's risk threshold is
// exactly the case both triggers exist to catch, and each trigger's own
// idempotency guard (escalated_at / risk_threshold_breached_at) only
// stops a second *sweep* from re-touching it -- nothing stopped both
// triggers firing within the *same* pass before filedThisPass
// (escalation.go) was added specifically to dedupe across them.
func TestAnIncidentThatBreachesBothTriggersInOnePassStillGetsExactlyOneTicket(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskbreachbothtriggers")
	db := env.DB
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	ctx := context.Background()

	tenant := env.NewTenant(t, "alpha-risk-both-triggers")
	fifty := 50
	if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
		t.Fatalf("set threshold: %v", err)
	}

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "RISKSWEEP-BOTH", Hostname: "RISKSWEEP-BOTH.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	// High severity, ten hours in the past: an already-overdue SLA (the
	// same shape seedOverdueIncident uses), and a risk score at the
	// configured threshold -- both triggers' own condition holds for this
	// one incident, in this one sweep pass.
	result, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().Add(-10 * time.Hour),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      "risk-threshold-both-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 90, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := db.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "risk-jira-both", URL: srv.URL, Enabled: true, AutoFileTicket: true,
	}, nil); err != nil {
		t.Fatalf("configure destination: %v", err)
	}

	escalationSweepOnce(ctx, db, log, reg, nil, "", nil, siem.ReachPrivate, nil)

	time.Sleep(300 * time.Millisecond)
	if hits != 1 {
		t.Errorf("webhook was hit %d times for one incident that breached both triggers in one pass, want exactly 1", hits)
	}
}
