package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
)

type harness struct {
	env    *storetest.Env
	svc    *ingest.Service
	now    time.Time
	tenant store.Tenant
	device tenancy.Device
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	h := &harness{env: env, now: time.Now().UTC().Truncate(time.Second)}
	h.svc = ingest.New(env.DB, func() time.Time { return h.now })
	h.tenant = env.NewTenant(t, "alpha-bank")

	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: h.tenant.ID, MachineID: "MACHINE-1",
		Hostname: "laptop-1.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	h.device = tenancy.Device{TenantID: h.tenant.ID, DeviceID: device.ID}

	return h
}

// event builds a plausible USB-block event.
func (h *harness) event(id string) protocol.Event {
	return protocol.Event{
		Schema:     protocol.Schema,
		EventID:    id,
		OccurredAt: h.now,
		Channel:    "usb",
		Operation:  "file_copy",
		Actor:      protocol.Actor{User: "samiran@bank.example", Process: "explorer.exe"},
		Object: protocol.Object{
			Path: `C:\Users\samiran\Documents\Customer_Data.xlsx`,
			Size: 2841923, SHA256: "9f2b",
		},
		Destination:    protocol.Destination{Kind: "removable", Serial: "4C530001", Volume: "E:"},
		Classification: protocol.Classification{Label: "RESTRICTED", Confidence: 0.94},
		Matches:        []protocol.MatchSummary{{Detector: "aadhaar", Count: 412, Confidence: 0.95}},
		Verdict:        protocol.VerdictSummary{Action: "block", Enforced: true},
		Agent:          protocol.AgentInfo{Version: "1.0.0", Mode: "enforce"},
	}
}

func (h *harness) ingest(t *testing.T, events ...protocol.Event) protocol.BatchAck {
	t.Helper()
	ack, err := h.svc.Ingest(context.Background(), h.device, protocol.EventBatch{Events: events})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return ack
}

func newEventID() string { return uuid.NewString() }

// --- Happy path -----------------------------------------------------------

func TestIngestStoresAnEvent(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ack := h.ingest(t, h.event(id))
	if len(ack.Accepted) != 1 || ack.Accepted[0] != id {
		t.Fatalf("accepted = %v, want [%s]", ack.Accepted, id)
	}
	if len(ack.Rejected) != 0 {
		t.Fatalf("rejected = %v", ack.Rejected)
	}

	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("stored %d events, want 1", len(events))
	}
	got := events[0]
	if got.EventID != id || got.Channel != "usb" || got.Verdict != "block" {
		t.Errorf("stored event does not match what was sent: %+v", got)
	}
	if got.DeviceID != h.device.DeviceID {
		t.Errorf("device = %v, want the certificate's device %v", got.DeviceID, h.device.DeviceID)
	}
	if got.RiskScore == 0 {
		t.Error("no risk score was computed")
	}
}

// TestRetriesAreIdempotent is the property that lets an agent retry as hard as
// it likes. Without it, a flaky uplink inflates every incident's event count and
// volume-based risk scoring becomes meaningless.
func TestRetriesAreIdempotent(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	first := h.ingest(t, h.event(id))
	second := h.ingest(t, h.event(id))

	if len(first.Accepted) != 1 {
		t.Fatalf("first send accepted = %v", first.Accepted)
	}
	if len(second.Accepted) != 0 || len(second.Duplicate) != 1 {
		t.Fatalf("second send: accepted = %v, duplicate = %v — the retry was not deduplicated",
			second.Accepted, second.Duplicate)
	}

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 {
		t.Fatalf("got %d incidents, want 1", len(incidents))
	}
	if incidents[0].EventCount != 1 {
		t.Errorf("event count = %d, want 1 — the retry was counted again", incidents[0].EventCount)
	}
}

func TestDuplicateWithinOneBatchIsReportedOnce(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ack := h.ingest(t, h.event(id), h.event(id))
	if len(ack.Accepted) != 1 || len(ack.Duplicate) != 1 {
		t.Errorf("accepted = %v, duplicate = %v, want one of each", ack.Accepted, ack.Duplicate)
	}
}

// --- Validation -----------------------------------------------------------

// TestEventForAnotherDeviceIsRejected: the device comes from the client
// certificate. An endpoint reporting on another machine's behalf would let one
// compromised laptop write history for the whole fleet.
func TestEventForAnotherDeviceIsRejected(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.DeviceID = uuid.NewString()

	ack := h.ingest(t, ev)
	if len(ack.Accepted) != 0 {
		t.Fatal("an event naming another device was accepted")
	}
	if ack.Rejected[id] == "" {
		t.Errorf("no rejection reason for %s", id)
	}
}

func TestEventMatchingItsOwnDeviceIsAccepted(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.DeviceID = h.device.DeviceID.String()

	if ack := h.ingest(t, ev); len(ack.Accepted) != 1 {
		t.Errorf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}
}

func TestInvalidEventsAreRejectedIndividually(t *testing.T) {
	h := newHarness(t)

	good := newEventID()
	cases := map[string]func(*protocol.Event){
		"unknown channel": func(e *protocol.Event) { e.Channel = "carrier-pigeon" },
		"unknown verdict": func(e *protocol.Event) { e.Verdict.Action = "vaporise" },
		"missing time":    func(e *protocol.Event) { e.OccurredAt = time.Time{} },
		"future time":     func(e *protocol.Event) { e.OccurredAt = h.now.Add(48 * time.Hour) },
		"ancient time":    func(e *protocol.Event) { e.OccurredAt = h.now.Add(-365 * 24 * time.Hour) },
		"negative size":   func(e *protocol.Event) { e.Object.Size = -1 },
		"oversized path":  func(e *protocol.Event) { e.Object.Path = string(make([]byte, 8192)) },
		"huge evidence":   func(e *protocol.Event) { e.Evidence = make([]byte, 32<<10) },
	}

	events := []protocol.Event{h.event(good)}
	ids := map[string]string{}
	for name, mutate := range cases {
		id := newEventID()
		ids[name] = id
		ev := h.event(id)
		mutate(&ev)
		events = append(events, ev)
	}

	ack := h.ingest(t, events...)

	// The one good event still lands: partial success is normal and must not
	// cost the agent the rest of its batch.
	if len(ack.Accepted) != 1 || ack.Accepted[0] != good {
		t.Errorf("accepted = %v, want only the valid event", ack.Accepted)
	}
	for name, id := range ids {
		if ack.Rejected[id] == "" {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestBatchLimits(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{}); err == nil {
		t.Error("an empty batch was accepted")
	}

	oversized := make([]protocol.Event, ingest.MaxBatchSize+1)
	for i := range oversized {
		oversized[i] = h.event(newEventID())
	}
	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: oversized}); err == nil {
		t.Error("an oversized batch was accepted")
	}
}

func TestMissingEventIDIsRejected(t *testing.T) {
	h := newHarness(t)

	ev := h.event("")
	ack := h.ingest(t, ev)

	if len(ack.Accepted) != 0 {
		t.Error("an event with no id was accepted")
	}
	if len(ack.Rejected) != 1 {
		t.Errorf("rejected = %v, want one entry", ack.Rejected)
	}
}

// --- Incident correlation -------------------------------------------------

// TestManyEventsBecomeOneIncident is the requirement from DATA_MODEL §2: one
// user copying four hundred files is one incident, not four hundred. Getting
// this wrong makes the console unusable on day one of a real deployment.
func TestManyEventsBecomeOneIncident(t *testing.T) {
	h := newHarness(t)

	events := make([]protocol.Event, 50)
	for i := range events {
		ev := h.event(newEventID())
		ev.OccurredAt = h.now.Add(time.Duration(i) * time.Second)
		events[i] = ev
	}
	ack := h.ingest(t, events...)
	if len(ack.Accepted) != 50 {
		t.Fatalf("accepted %d of 50", len(ack.Accepted))
	}

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 {
		t.Fatalf("got %d incidents, want 1 for a burst from one user on one channel", len(incidents))
	}
	if incidents[0].EventCount != 50 {
		t.Errorf("event count = %d, want 50", incidents[0].EventCount)
	}
	// Volume should have pushed the score above what a single event scores.
	if incidents[0].RiskScore < 70 {
		t.Errorf("risk score = %d, want volume to have escalated it", incidents[0].RiskScore)
	}
}

func TestDifferentUsersProduceDifferentIncidents(t *testing.T) {
	h := newHarness(t)

	a := h.event(newEventID())
	b := h.event(newEventID())
	b.Actor.User = "another@bank.example"

	h.ingest(t, a, b)

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 2 {
		t.Errorf("got %d incidents, want 2 for two different users", len(incidents))
	}
}

func TestDifferentChannelsProduceDifferentIncidents(t *testing.T) {
	h := newHarness(t)

	a := h.event(newEventID())
	b := h.event(newEventID())
	b.Channel = "print"
	b.Destination.Kind = "printer"

	h.ingest(t, a, b)

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 2 {
		t.Errorf("got %d incidents, want 2 for two different channels", len(incidents))
	}
}

// TestSeparateHoursProduceSeparateIncidents: the dedupe window bounds an
// incident. A campaign spanning a week should read as a series an analyst can
// see progressing, not one incident that never closes.
func TestSeparateHoursProduceSeparateIncidents(t *testing.T) {
	h := newHarness(t)

	early := h.event(newEventID())
	early.OccurredAt = h.now.Add(-3 * time.Hour)
	late := h.event(newEventID())

	h.ingest(t, early, late)

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 2 {
		t.Errorf("got %d incidents, want 2 for events three hours apart", len(incidents))
	}
}

// TestAllowedEventsDoNotCreateIncidents: telemetry is not an alert. An incident
// queue that fills with permitted activity is a queue nobody reads.
func TestAllowedEventsDoNotCreateIncidents(t *testing.T) {
	h := newHarness(t)

	ev := h.event(newEventID())
	ev.Verdict.Action = "allow"
	ev.Verdict.Enforced = false

	if ack := h.ingest(t, ev); len(ack.Accepted) != 1 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}

	incidents, err := h.env.DB.ListIncidents(context.Background(), h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 0 {
		t.Errorf("got %d incidents for an allowed operation, want 0", len(incidents))
	}

	// The event is still stored: visibility does not depend on a violation.
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Errorf("stored %d events, want 1", len(events))
	}
}

// TestRecurrenceReopensAResolvedIncident: "the thing you closed is happening
// again" is a different signal from "a new thing is happening", and silently
// incrementing a resolved incident would hide it.
func TestRecurrenceReopensAResolvedIncident(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	h.ingest(t, h.event(newEventID()))

	incidents, err := h.env.DB.ListIncidents(ctx, h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 {
		t.Fatalf("got %d incidents, want 1", len(incidents))
	}

	analyst, err := h.env.DB.CreateUser(ctx, store.User{
		TenantID: h.tenant.ID, Email: "analyst@bank.example", Role: "analyst",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.ResolveIncident(ctx, h.tenant.ID, incidents[0].ID, "false_positive", analyst.ID); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	// Same user, channel, and hour: the same incident recurs.
	h.ingest(t, h.event(newEventID()))

	reopened, err := h.env.DB.ListIncidents(ctx, h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened) != 1 {
		t.Fatalf("got %d incidents, want 1", len(reopened))
	}
	if reopened[0].Status != "new" {
		t.Errorf("status = %q, want new — a recurrence did not reopen the incident", reopened[0].Status)
	}
	if reopened[0].Resolution != nil {
		t.Errorf("resolution = %v, want it cleared on reopen", *reopened[0].Resolution)
	}
	if reopened[0].EventCount != 2 {
		t.Errorf("event count = %d, want 2", reopened[0].EventCount)
	}
}

// --- Isolation ------------------------------------------------------------

func TestEventsAreTenantScoped(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	h.ingest(t, h.event(newEventID()))

	other := h.env.NewTenant(t, "beta-nbfc")
	events, err := h.env.DB.ListEvents(ctx, other.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Errorf("tenant B sees %d of tenant A's events", len(events))
	}

	incidents, err := h.env.DB.ListIncidents(ctx, other.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 0 {
		t.Errorf("tenant B sees %d of tenant A's incidents", len(incidents))
	}
}

// TestEventIDsCollideAcrossTenantsWithoutInterfering: event ids are client
// generated, so two tenants can produce the same one. Dedupe is scoped to the
// tenant, or one customer could suppress another's events by guessing ids.
func TestEventIDsCollideAcrossTenantsWithoutInterfering(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	sharedID := newEventID()

	h.ingest(t, h.event(sharedID))

	other := h.env.NewTenant(t, "beta-nbfc")
	otherDevice, err := h.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: other.ID, MachineID: "MACHINE-B", Hostname: "b", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}

	ack, err := h.svc.Ingest(ctx, tenancy.Device{TenantID: other.ID, DeviceID: otherDevice.ID},
		protocol.EventBatch{Events: []protocol.Event{h.event(sharedID)}})
	if err != nil {
		t.Fatalf("ingest for tenant B: %v", err)
	}
	if len(ack.Accepted) != 1 {
		t.Errorf("tenant B's event was treated as a duplicate of tenant A's: %+v", ack)
	}
}
