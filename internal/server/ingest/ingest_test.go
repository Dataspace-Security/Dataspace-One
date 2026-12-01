package ingest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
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

type harness struct {
	env    *storetest.Env
	svc    *ingest.Service
	reg    *metrics.Registry
	now    time.Time
	tenant store.Tenant
	device tenancy.Device
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	h := &harness{env: env, now: time.Now().UTC().Truncate(time.Second), reg: metrics.New()}
	h.svc = ingest.New(env.DB, func() time.Time { return h.now }, h.reg)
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
		"ancient time":    func(e *protocol.Event) { e.OccurredAt = h.now.Add(-500 * 24 * time.Hour) },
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

// ai_response is this session's own addition to validChannels -- the AI
// assistant's reply, the direction opposite ai_prompt. Accepted the same way
// any other recognised channel is, with no special-casing in the ingest path
// itself: the channel-specific behaviour (detective-only enforcement,
// publish-time refusal of approve/sanitize/redact) all lives upstream of
// here, in the browser host and the policy API.
func TestAIResponseIsAnAcceptedChannel(t *testing.T) {
	h := newHarness(t)
	id := newEventID()
	ev := h.event(id)
	ev.Channel = "ai_response"
	ev.Operation = "response"
	ev.Destination = protocol.Destination{Kind: "external", Domain: "rag-assistant.internal.example"}

	ack := h.ingest(t, ev)
	if len(ack.Accepted) != 1 || ack.Accepted[0] != id {
		t.Fatalf("accepted = %v, want [%s]: ai_response must be a recognised channel", ack.Accepted, id)
	}
	if reason, rejected := ack.Rejected[id]; rejected {
		t.Fatalf("ai_response was rejected: %s", reason)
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
	// dedupeKey buckets by ingest.IncidentWindow (one hour, truncated). A
	// burst that happens to start within the last 49 seconds of an hour would
	// straddle two buckets by wall-clock coincidence alone -- nothing to do
	// with correlation being wrong -- so pin the burst's start well clear of
	// that boundary rather than trusting whatever moment the test happens to
	// run at.
	h.now = h.now.Truncate(time.Hour).Add(30 * time.Minute)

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

// TestADeviceCannotWriteAnotherTenantsEvent: the certificate's tenant and
// device are the only identity ingest will store. Naming the other tenant's
// device on the wire is a mismatch, and the event lands in neither tenant.
func TestADeviceCannotWriteAnotherTenantsEvent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	other := h.env.NewTenant(t, "beta-nbfc")
	otherDevice, err := h.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: other.ID, MachineID: "MACHINE-B", Hostname: "b", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}

	id := newEventID()
	ev := h.event(id)
	ev.DeviceID = otherDevice.ID.String()
	ack := h.ingest(t, ev)
	if len(ack.Accepted) != 0 {
		t.Fatal("an event naming another tenant's device was accepted")
	}
	if ack.Rejected[id] == "" {
		t.Fatalf("no rejection for %s", id)
	}

	for _, tenant := range []uuid.UUID{h.tenant.ID, other.ID} {
		events, err := h.env.DB.ListEvents(ctx, tenant, store.EventFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.EventID == id {
				t.Fatalf("event %s was stored for tenant %s", id, tenant)
			}
		}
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

// --- Exact-match results and the score's derivation -------------------------

// storedEvent reads one event back by its client id.
func (h *harness) storedEvent(t *testing.T, eventID string) store.Event {
	t.Helper()
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	for _, e := range events {
		if e.EventID == eventID {
			return e
		}
	}
	t.Fatalf("event %s was not stored", eventID)
	return store.Event{}
}

// TestExactMatchResultsReachTheServer.
//
// The endpoint has always worked out whether a file contains the tenant's own
// customer records and used it to choose a verdict. Until the event carried
// them, that answer died on the laptop: the console could not show it, the risk
// model could not weigh it, and the SIEM feed could not carry it. This is the
// test that says it travels.
func TestExactMatchResultsReachTheServer(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Datasets = []protocol.DatasetHit{
		{Dataset: "customers", Records: 412, Fields: 3},
		{Dataset: "staff", Records: 2, Fields: 2},
	}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	var hits []map[string]any
	if err := json.Unmarshal(stored.Datasets, &hits); err != nil {
		t.Fatalf("stored datasets are not an array: %v (%s)", err, stored.Datasets)
	}
	if len(hits) != 2 {
		t.Fatalf("stored %d dataset hits, want 2: %s", len(hits), stored.Datasets)
	}
	if hits[0]["dataset"] != "customers" || hits[0]["records"] != float64(412) {
		t.Errorf("first hit = %v, want customers/412", hits[0])
	}
}

// A hit with no records is not a hit. Storing one would read in the console as
// "this file contains our customers" about a file that matched nothing.
func TestEmptyDatasetHitsAreNotStored(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Datasets = []protocol.DatasetHit{
		{Dataset: "customers", Records: 0, Fields: 0},
		{Dataset: "", Records: 5},
	}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	if string(stored.Datasets) != "[]" {
		t.Fatalf("datasets = %s, want an empty array", stored.Datasets)
	}
}

// TestFingerprintResultsReachTheServer is TestExactMatchResultsReachTheServer's
// own shape, for the other exact-content match.
func TestFingerprintResultsReachTheServer(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Fingerprints = []protocol.FingerprintHit{
		{Name: "merger-memo", Matched: 40, Total: 53, Similarity: 0.7547},
	}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	var hits []map[string]any
	if err := json.Unmarshal(stored.Fingerprints, &hits); err != nil {
		t.Fatalf("stored fingerprints are not an array: %v (%s)", err, stored.Fingerprints)
	}
	if len(hits) != 1 {
		t.Fatalf("stored %d fingerprint hits, want 1: %s", len(hits), stored.Fingerprints)
	}
	if hits[0]["name"] != "merger-memo" || hits[0]["matched"] != float64(40) {
		t.Errorf("first hit = %v, want merger-memo/40", hits[0])
	}
}

// TestEmptyFingerprintHitsAreNotStored is TestEmptyDatasetHitsAreNotStored's
// own shape: a hit with nothing matched reads in the console as "this is one
// of our known-sensitive documents" about a file that matched nothing.
func TestEmptyFingerprintHitsAreNotStored(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Fingerprints = []protocol.FingerprintHit{
		{Name: "merger-memo", Matched: 0, Total: 53},
		{Name: "", Matched: 5, Total: 10},
	}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	if string(stored.Fingerprints) != "[]" {
		t.Fatalf("fingerprints = %s, want an empty array", stored.Fingerprints)
	}
}

// TestTheScoresDerivationIsStored is the promise the risk package opens with:
// an analyst has to be able to look at a score and say why. The scorer built
// that explanation from the first release and the signature it was called
// through could only return an integer, so it was discarded every time.
func TestTheScoresDerivationIsStored(t *testing.T) {
	h := newHarness(t)
	id := newEventID()
	h.ingest(t, h.event(id))

	stored := h.storedEvent(t, id)

	var factors []struct {
		Name   string `json:"name"`
		Points int    `json:"points"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(stored.RiskFactors, &factors); err != nil {
		t.Fatalf("stored risk factors are not an array: %v (%s)", err, stored.RiskFactors)
	}
	if len(factors) == 0 {
		t.Fatalf("an event scored %d with no recorded derivation; the console can only "+
			"show a number nobody can argue with", stored.RiskScore)
	}

	sum := 0
	for _, f := range factors {
		if f.Name == "" || f.Reason == "" {
			t.Errorf("stored factor %+v is missing its name or reason", f)
		}
		sum += f.Points
	}
	if sum != stored.RiskScore {
		t.Errorf("stored factors sum to %d but the stored score is %d; a derivation that "+
			"does not reconcile is worse than none", sum, stored.RiskScore)
	}
}

// The exact-match count has to reach the score, not merely the row beside it.
func TestExactMatchesChangeTheStoredScore(t *testing.T) {
	h := newHarness(t)

	plain := newEventID()
	h.ingest(t, h.event(plain))

	withHits := newEventID()
	ev := h.event(withHits)
	// A different path, so this lands in its own incident and the volume factor
	// does not account for the difference.
	ev.Object.Path = `C:\Users\samiran\Documents\Other_Extract.xlsx`
	ev.Datasets = []protocol.DatasetHit{{Dataset: "customers", Records: 400, Fields: 3}}
	h.ingest(t, ev)

	before := h.storedEvent(t, plain).RiskScore
	after := h.storedEvent(t, withHits).RiskScore
	if after <= before {
		t.Fatalf("an event matching 400 of the tenant's own records scored %d, no more than "+
			"the %d of one that matched none", after, before)
	}

	var factors []map[string]any
	if err := json.Unmarshal(h.storedEvent(t, withHits).RiskFactors, &factors); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range factors {
		if f["name"] == "exact_match" {
			found = true
		}
	}
	if !found {
		t.Errorf("the score rose but no exact_match factor explains it: %v", factors)
	}
}

// TestOffHoursReachesTheStoredScore.
//
// hours_test.go proves WorkingHours.IsOutside is right; this proves anything
// calls it. The two are not the same test, and the difference is the whole
// defect being fixed here: risk.Input.OffHours was correct, documented, and
// weighted for as long as it had existed, and no code path ever set it.
func TestOffHoursReachesTheStoredScore(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skipf("no tzdata on this machine: %v", err)
	}

	h := newHarness(t)

	// Two recent instants inside the retention window: the most recent Sunday at
	// 03:00 IST, and the most recent weekday at 11:00 IST.
	night := recentAt(h.now, loc, time.Sunday, 3)
	day := recentAt(h.now, loc, time.Tuesday, 11)

	nightID, dayID := newEventID(), newEventID()

	nightEv := h.event(nightID)
	nightEv.OccurredAt = night
	nightEv.Object.Path = `C:\Users\samiran\Documents\Night_Extract.xlsx`
	h.ingest(t, nightEv)

	dayEv := h.event(dayID)
	dayEv.OccurredAt = day
	dayEv.Object.Path = `C:\Users\samiran\Documents\Day_Extract.xlsx`
	h.ingest(t, dayEv)

	nightScore := h.storedEvent(t, nightID).RiskScore
	dayScore := h.storedEvent(t, dayID).RiskScore
	if nightScore <= dayScore {
		t.Fatalf("the same copy at 03:00 on a Sunday scored %d and at 11:00 on a Tuesday "+
			"scored %d; the off-hours signal is not reaching the score", nightScore, dayScore)
	}

	var factors []map[string]any
	if err := json.Unmarshal(h.storedEvent(t, nightID).RiskFactors, &factors); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range factors {
		if f["name"] == "off_hours" {
			found = true
		}
	}
	if !found {
		t.Errorf("the night event scored higher but no off_hours factor explains it: %v", factors)
	}
}

// recentAt returns the most recent instant at hour on weekday, in loc, strictly
// before now. Recent because ingest rejects anything older than its retention
// window, and an absolute date in a test would start failing on a schedule.
func recentAt(now time.Time, loc *time.Location, weekday time.Weekday, hour int) time.Time {
	t := now.In(loc)
	for i := 0; i < 14; i++ {
		candidate := time.Date(t.Year(), t.Month(), t.Day()-i, hour, 0, 0, 0, loc)
		if candidate.Weekday() == weekday && candidate.Before(now) {
			return candidate
		}
	}
	return now.Add(-24 * time.Hour)
}

// TestAConfiguredWorkingWeekChangesTheScore.
//
// The default is an Indian bank's, and the default being right for the target
// market is exactly why this needs its own test: a scorer that ignored the
// tenant's configuration and always used the default would pass every other
// test in this file.
func TestAConfiguredWorkingWeekChangesTheScore(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skipf("no tzdata on this machine: %v", err)
	}

	h := newHarness(t)
	night := recentAt(h.now, loc, time.Tuesday, 3) // 03:00, outside the default week

	before := newEventID()
	ev := h.event(before)
	ev.OccurredAt = night
	ev.Object.Path = `C:\Users\samiran\Documents\Before.xlsx`
	h.ingest(t, ev)

	// A tenant running a night shift: 00:00-08:00, every day.
	if err := h.env.DB.SetWorkingHours(context.Background(), h.tenant.ID,
		store.TenantWorkingHours{
			StartMinute: 0, EndMinute: 8 * 60,
			Days: 0b1111111, Timezone: "Asia/Kolkata",
		}); err != nil {
		t.Fatalf("set working hours: %v", err)
	}

	after := newEventID()
	ev2 := h.event(after)
	ev2.OccurredAt = night
	ev2.Object.Path = `C:\Users\samiran\Documents\After.xlsx`
	h.ingest(t, ev2)

	beforeScore := h.storedEvent(t, before).RiskScore
	afterScore := h.storedEvent(t, after).RiskScore
	if afterScore >= beforeScore {
		t.Fatalf("03:00 scored %d before the tenant declared a night shift and %d after; "+
			"the configured week is being ignored in favour of the default",
			beforeScore, afterScore)
	}
}

// Configuration that would mark every hour as outside is refused, rather than
// silently adding points to every event in the deployment.
func TestAnInvertedWorkingDayIsRefused(t *testing.T) {
	h := newHarness(t)
	err := h.env.DB.SetWorkingHours(context.Background(), h.tenant.ID,
		store.TenantWorkingHours{
			StartMinute: 19 * 60, EndMinute: 9 * 60,
			Days: 0b0011111, Timezone: "Asia/Kolkata",
		})
	if err == nil {
		t.Fatal("a working day that ends before it starts was accepted; every event in " +
			"the tenant would gain the off-hours factor and nothing would look wrong")
	}
}

// TestPrivilegedUserReachesTheStoredScore.
//
// privileged_test.go proves PrivilegedUsers.Matches is right; this proves
// anything calls it. The two are not the same test, and the difference is
// the whole defect being fixed here: risk.Input.PrivilegedUser was correct,
// documented, and weighted for as long as the scorer had existed, and no
// code path ever set it.
func TestPrivilegedUserReachesTheStoredScore(t *testing.T) {
	h := newHarness(t)

	if err := h.env.DB.SetPrivilegedUsers(context.Background(), h.tenant.ID,
		[]string{"samiran@bank.example"}); err != nil {
		t.Fatalf("set privileged users: %v", err)
	}

	privilegedID, ordinaryID := newEventID(), newEventID()

	privilegedEv := h.event(privilegedID)
	privilegedEv.Actor.User = "samiran@bank.example"
	privilegedEv.Object.Path = `C:\Users\samiran\Documents\Privileged.xlsx`
	h.ingest(t, privilegedEv)

	ordinaryEv := h.event(ordinaryID)
	ordinaryEv.Actor.User = "junior@bank.example"
	ordinaryEv.Object.Path = `C:\Users\samiran\Documents\Ordinary.xlsx`
	h.ingest(t, ordinaryEv)

	privilegedScore := h.storedEvent(t, privilegedID).RiskScore
	ordinaryScore := h.storedEvent(t, ordinaryID).RiskScore
	if privilegedScore <= ordinaryScore {
		t.Fatalf("an otherwise-identical event by a configured privileged actor scored %d, "+
			"no more than the %d an ordinary actor's copy scored; the privileged-user signal "+
			"is not reaching the score", privilegedScore, ordinaryScore)
	}

	var factors []map[string]any
	if err := json.Unmarshal(h.storedEvent(t, privilegedID).RiskFactors, &factors); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range factors {
		if f["name"] == "privileged_user" {
			found = true
		}
	}
	if !found {
		t.Errorf("the privileged actor's event scored higher but no privileged_user factor explains it: %v", factors)
	}
}

// A tenant with no privileged users configured must score every actor as
// ordinary -- the same failure mode WorkingHours chooses for its own zero
// value, so a configuration that failed to load never silently inflates
// every event's score.
func TestNoPrivilegedUsersConfiguredScoresEveryoneOrdinary(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Actor.User = "samiran@bank.example"
	h.ingest(t, ev)

	var factors []map[string]any
	if err := json.Unmarshal(h.storedEvent(t, id).RiskFactors, &factors); err != nil {
		t.Fatal(err)
	}
	for _, f := range factors {
		if f["name"] == "privileged_user" {
			t.Errorf("privileged_user factor fired with no tenant configuration: %v", factors)
		}
	}
}

// --- Business justifications ------------------------------------------------

// TestAJustificationIsStored. protocol.VerdictSummary has carried this field
// since the wire format was written; nothing filled it until the endpoint
// learned to ask, and nothing stored it until now.
func TestAJustificationIsStored(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	const reason = "Quarterly reconciliation for CHG-4417, approved by Ops."
	ev := h.event(id)
	ev.Verdict = protocol.VerdictSummary{Action: "justify", Justification: reason}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	if stored.Justification != reason {
		t.Fatalf("justification = %q, want %q", stored.Justification, reason)
	}
	if stored.Declined {
		t.Error("an event with a reason was marked declined")
	}
}

// Declined is a different fact from "no justification recorded": one means the
// user was asked and refused, the other that they were never asked.
func TestADeclinedPromptIsDistinguishable(t *testing.T) {
	h := newHarness(t)

	declined, never := newEventID(), newEventID()

	ev := h.event(declined)
	ev.Verdict = protocol.VerdictSummary{Action: "justify", Declined: true, Enforced: true}
	ev.Object.Path = `C:\Users\samiran\Documents\Declined.xlsx`
	h.ingest(t, ev)

	h.ingest(t, h.event(never))

	if got := h.storedEvent(t, declined); !got.Declined || got.Justification != "" {
		t.Errorf("a declined prompt stored justification=%q declined=%v",
			got.Justification, got.Declined)
	}
	if got := h.storedEvent(t, never); got.Declined {
		t.Error("an event nobody was asked about is marked declined")
	}
}

// TestRedactedAndSanitizedReachTheServer: docs/features/04-policy-enforcement.md's
// CDR entry named this gap explicitly -- a sanitized upload or a redacted
// paste was reported back identically to one the policy matched but had
// nothing to actually rewrite. Both booleans are independent facts, set
// from the decision loop's own rewrite gate, not from Verdict.Action alone.
func TestRedactedAndSanitizedReachTheServer(t *testing.T) {
	h := newHarness(t)

	redacted, sanitized, neither := newEventID(), newEventID(), newEventID()

	ev := h.event(redacted)
	ev.Verdict = protocol.VerdictSummary{Action: "block", Enforced: true, Redacted: true}
	h.ingest(t, ev)

	ev = h.event(sanitized)
	ev.Verdict = protocol.VerdictSummary{Action: "block", Enforced: true, Sanitized: true}
	h.ingest(t, ev)

	h.ingest(t, h.event(neither))

	if got := h.storedEvent(t, redacted); !got.Redacted || got.Sanitized {
		t.Errorf("redacted event stored redacted=%v sanitized=%v, want true, false",
			got.Redacted, got.Sanitized)
	}
	if got := h.storedEvent(t, sanitized); got.Redacted || !got.Sanitized {
		t.Errorf("sanitized event stored redacted=%v sanitized=%v, want false, true",
			got.Redacted, got.Sanitized)
	}
	if got := h.storedEvent(t, neither); got.Redacted || got.Sanitized {
		t.Errorf("an ordinary event stored redacted=%v sanitized=%v, want false, false",
			got.Redacted, got.Sanitized)
	}
}

// The field is free text a user types. It is the one place a caller can push
// arbitrary content into the event store through a path built to keep content
// out of it, so the ceiling is enforced at ingest and not only at the endpoint.
func TestAnOversizedJustificationIsTruncatedAtIngest(t *testing.T) {
	h := newHarness(t)
	id := newEventID()

	ev := h.event(id)
	ev.Verdict = protocol.VerdictSummary{
		Action:        "justify",
		Justification: strings.Repeat("A", ingest.MaxJustificationLen*4),
	}
	h.ingest(t, ev)

	stored := h.storedEvent(t, id)
	if len(stored.Justification) > ingest.MaxJustificationLen {
		t.Fatalf("stored %d bytes, want at most %d",
			len(stored.Justification), ingest.MaxJustificationLen)
	}
	if stored.Justification == "" {
		t.Error("an oversized justification was dropped entirely rather than truncated")
	}
}

// --- Destination ----------------------------------------------------------
//
// Where the data went. The columns have existed since 0005 and were read back
// by exactly one query -- the policy simulator's replay -- so an analyst could
// see that a file holding four hundred Aadhaar numbers was copied and not
// whether it went to a stick, a personal mailbox, or another folder on the same
// disk.

func TestTheDestinationReachesTheEventList(t *testing.T) {
	h := newHarness(t)
	ev := h.event(newEventID())
	ev.Destination = protocol.Destination{
		Kind: "removable", VID: "0781", PID: "5583",
		Serial: "4C530001120207115172", Volume: "E:",
	}

	h.ingest(t, ev)
	got := h.only(t)

	if got.DestinationKind != "removable" {
		t.Errorf("kind = %q", got.DestinationKind)
	}
	if got.DestinationDetail != "4C530001120207115172" {
		t.Errorf("detail = %q", got.DestinationDetail)
	}
	if got.DestinationVID != "0781" || got.DestinationPID != "5583" {
		t.Errorf("vendor/product = %q/%q, want 0781/5583",
			got.DestinationVID, got.DestinationPID)
	}
}

// The agent normalises these before it sends them. The server normalises again
// because ingest is a boundary and an agent is a program on somebody's laptop:
// a fleet where half the rows say "0781" and half say "0781" in capitals cannot
// be grouped by vendor, and nothing downstream would report the problem.
func TestTheServerNormalisesTheVendorItIsSent(t *testing.T) {
	h := newHarness(t)
	ev := h.event(newEventID())
	ev.Destination = protocol.Destination{Kind: "removable", VID: "0ABC", PID: "DEF0"}

	h.ingest(t, ev)
	got := h.only(t)

	if got.DestinationVID != "0abc" || got.DestinationPID != "def0" {
		t.Fatalf("vendor/product = %q/%q, want 0abc/def0",
			got.DestinationVID, got.DestinationPID)
	}
}

// A vendor id is four hex digits and nothing else. Anything else is discarded
// rather than stored, because every reader downstream -- a console column, a
// SIEM rule, a group-by -- treats this column as an identifier.
//
// The event itself still lands. A malformed vendor id is not a reason to lose
// the fact that a restricted file was copied.
func TestAMalformedVendorIDIsDiscardedAndTheEventIsKept(t *testing.T) {
	for name, id := range map[string]string{
		"too long":  "0781a",
		"too short": "078",
		"not hex":   "07g1",
		"decorated": "0x78",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			ev := h.event(newEventID())
			ev.Destination = protocol.Destination{Kind: "removable", VID: id, PID: "5583"}

			ack := h.ingest(t, ev)
			if len(ack.Accepted) != 1 {
				t.Fatalf("the event was rejected over a vendor id: %v", ack.Rejected)
			}
			got := h.only(t)
			if got.DestinationVID != "" {
				t.Errorf("stored %q from %q", got.DestinationVID, id)
			}
			if got.DestinationPID != "5583" {
				t.Errorf("a bad vendor id cost the product id: %q", got.DestinationPID)
			}
		})
	}
}

// only returns the single stored event, failing if there is not exactly one.
func (h *harness) only(t *testing.T) store.Event {
	t.Helper()
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("stored %d events, want 1", len(events))
	}
	return events[0]
}

// --- Observability --------------------------------------------------------
//
// `dssone_events_total` was a declared metric name from the day the metrics package
// was written and nothing ever incremented it. The control plane's only signal
// that a bank's endpoints were still reporting was the HTTP request count --
// which stays perfectly healthy while every event in every batch is thrown away.

func TestAcceptedEventsAreCounted(t *testing.T) {
	h := newHarness(t)
	h.ingest(t, h.event(newEventID()), h.event(newEventID()))

	if got := h.metric(t, `dssone_events_total{outcome="accepted"}`); got != 2 {
		t.Fatalf("accepted counter = %v, want 2", got)
	}
}

// Duplicates get their own outcome rather than being folded into accepted. They
// are normal -- the agent retries hard by design -- and a fleet whose entire
// stream has become retries is a fleet that has stopped making progress, which
// is indistinguishable from a healthy one if the two share a series.
//
// There are two ways to be a duplicate and they are different code paths: the
// same id twice inside one batch, caught in memory, and the same id in a later
// batch, caught by the database. The first version of this test only exercised
// the second, and a mutation removing the in-batch counter survived it.
func TestDuplicatesAreCountedSeparatelyFromAcceptances(t *testing.T) {
	t.Run("across batches", func(t *testing.T) {
		h := newHarness(t)
		id := newEventID()
		h.ingest(t, h.event(id))
		h.ingest(t, h.event(id))

		if got := h.metric(t, `dssone_events_total{outcome="accepted"}`); got != 1 {
			t.Errorf("accepted counter = %v, want 1", got)
		}
		if got := h.metric(t, `dssone_events_total{outcome="duplicate"}`); got != 1 {
			t.Errorf("duplicate counter = %v, want 1", got)
		}
	})

	t.Run("within one batch", func(t *testing.T) {
		h := newHarness(t)
		id := newEventID()
		h.ingest(t, h.event(id), h.event(id))

		if got := h.metric(t, `dssone_events_total{outcome="accepted"}`); got != 1 {
			t.Errorf("accepted counter = %v, want 1", got)
		}
		if got := h.metric(t, `dssone_events_total{outcome="duplicate"}`); got != 1 {
			t.Errorf("duplicate counter = %v, want 1 — the in-batch duplicate was "+
				"reported in the acknowledgement and counted nowhere", got)
		}
	})
}

// The series that matters most. A rejected event is a permanently lost event:
// the acknowledgement tells the agent to drop it from its spool and nothing
// sends it again.
func TestRejectedEventsAreCountedWithTheirReason(t *testing.T) {
	h := newHarness(t)

	bad := h.event(newEventID())
	bad.Channel = "carrier-pigeon"
	h.ingest(t, bad, h.event(newEventID()))

	if got := h.metric(t, `dssone_events_total{outcome="rejected"}`); got != 1 {
		t.Errorf("rejected counter = %v, want 1", got)
	}
	if got := h.metric(t, `dssone_events_rejected_total{reason="unknown_channel"}`); got != 1 {
		t.Errorf("unknown_channel counter = %v, want 1", got)
	}
	// And the good one in the same batch still counts as accepted, because
	// partial success is the normal case.
	if got := h.metric(t, `dssone_events_total{outcome="accepted"}`); got != 1 {
		t.Errorf("accepted counter = %v, want 1", got)
	}
}

// The reason label must never be the rejection message.
//
// Two of the messages quote what the agent sent. A label taken from one would
// let a single misbehaving endpoint mint a new time series per event on a scrape
// endpoint that has no authentication -- and the registry's own guard would not
// stop it: that guard refuses tenant-ish names and id-shaped values, which is a
// disclosure defence, not a cardinality one.
func TestOneMisbehavingAgentCannotInventTimeSeries(t *testing.T) {
	h := newHarness(t)

	var events []protocol.Event
	for i := 0; i < 20; i++ {
		ev := h.event(newEventID())
		ev.Channel = fmt.Sprintf("made-up-channel-%d", i)
		events = append(events, ev)
	}
	h.ingest(t, events...)

	scrape := h.reg.Render()
	if n := strings.Count(scrape, "dssone_events_rejected_total{"); n != 1 {
		t.Fatalf("20 distinct bad channels produced %d series, want 1:\n%s", n, scrape)
	}
	if strings.Contains(scrape, "made-up-channel") {
		t.Fatalf("agent-supplied text reached a metric label:\n%s", scrape)
	}
	if got := h.metric(t, `dssone_events_rejected_total{reason="unknown_channel"}`); got != 20 {
		t.Errorf("unknown_channel counter = %v, want 20", got)
	}
}

// Every rejection path has to carry a code from the closed set. A path added
// without one lands in "unknown", which is legible but useless, so this is the
// test that notices before an operator does.
func TestEveryRejectionCarriesAKnownReason(t *testing.T) {
	h := newHarness(t)

	mutations := map[string]func(*protocol.Event){
		"unknown channel": func(e *protocol.Event) { e.Channel = "carrier-pigeon" },
		"unknown verdict": func(e *protocol.Event) { e.Verdict.Action = "vaporise" },
		"missing time":    func(e *protocol.Event) { e.OccurredAt = time.Time{} },
		"future time":     func(e *protocol.Event) { e.OccurredAt = h.now.Add(48 * time.Hour) },
		"ancient time":    func(e *protocol.Event) { e.OccurredAt = h.now.Add(-500 * 24 * time.Hour) },
		"negative size":   func(e *protocol.Event) { e.Object.Size = -1 },
		"oversized path":  func(e *protocol.Event) { e.Object.Path = string(make([]byte, 8192)) },
		"huge evidence":   func(e *protocol.Event) { e.Evidence = make([]byte, 32<<10) },
		"wrong device":    func(e *protocol.Event) { e.DeviceID = uuid.NewString() },
		"no event id":     func(e *protocol.Event) { e.EventID = "" },
	}

	var events []protocol.Event
	for _, mutate := range mutations {
		ev := h.event(newEventID())
		mutate(&ev)
		events = append(events, ev)
	}
	h.ingest(t, events...)

	if got := h.metric(t, `dssone_events_rejected_total{reason="unknown"}`); got != 0 {
		t.Errorf("%v rejections fell through to the unknown reason; a rejection path "+
			"was added without a code in rejection.go", got)
	}
	if got := h.metric(t, `dssone_events_total{outcome="rejected"}`); got != float64(len(mutations)) {
		t.Errorf("rejected counter = %v, want %d", got, len(mutations))
	}
}

// No tenant in any label, ever. The registry enforces it, and this is the
// assertion that the new call sites are actually subject to that enforcement
// rather than sitting beside it.
func TestTheEventCountersCarryNoTenant(t *testing.T) {
	h := newHarness(t)
	h.ingest(t, h.event(newEventID()))

	scrape := h.reg.Render()
	for _, forbidden := range []string{"tenant", "device_id", h.tenant.ID.String(), h.device.DeviceID.String()} {
		if strings.Contains(scrape, forbidden) {
			t.Errorf("%q appears in the scrape:\n%s", forbidden, scrape)
		}
	}
}

// metric reads one rendered series, returning 0 when it is absent -- which is
// the same thing a scraper sees and the exact state this whole section exists
// to make impossible to miss.
func (h *harness) metric(t *testing.T, series string) float64 {
	t.Helper()
	for _, line := range strings.Split(h.reg.Render(), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok || name != series {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			t.Fatalf("unparseable value for %s: %q", series, value)
		}
		return f
	}
	return 0
}

// A series that does not exist is not a series reading zero.
//
// This registry publishes a series on first use, which is right for almost
// everything here and wrong for this one: the alert an operator wants is
// `rate(dssone_events_total{outcome="accepted"}[15m]) == 0`, and in PromQL a
// comparison against an absent series matches nothing. Without this, the single
// case that alert exists for -- a deployment where the fleet has never reported
// at all -- is the one case it stays silent for.
func TestTheEventCountersArePublishedBeforeAnyEventArrives(t *testing.T) {
	h := newHarness(t)

	scrape := h.reg.Render()
	for _, outcome := range []string{"accepted", "duplicate", "rejected"} {
		series := `dssone_events_total{outcome="` + outcome + `"}`
		if !strings.Contains(scrape, series) {
			t.Errorf("%s is absent from a fresh scrape; an alert comparing it to zero "+
				"would never fire on a control plane no agent has ever reached:\n%s",
				series, scrape)
		}
		if got := h.metric(t, series); got != 0 {
			t.Errorf("%s starts at %v, want 0", series, got)
		}
	}
}

// --- Storage failure --------------------------------------------------------

// The database becoming unreachable mid-batch -- a lost connection, the API
// and ingest tiers partitioned from Postgres, the disk it runs on filling up
// -- is the one failure class Service.Ingest's own comment already names an
// intent for ("a storage failure is ours, not the agent's... the agent keeps
// the event spooled and tries again") but that intent had never been run
// against an actual failure, only read. This is that proof: a second,
// independent connection pool to the same database, closed out from under the
// service mid-call, is the closest a single test binary gets to a real
// network partition without faking one.
func TestIngestFailsClosedWhenStorageIsUnreachable(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "beta-bank")
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "MACHINE-DOWN", Hostname: "laptop-down.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	dev := tenancy.Device{TenantID: tenant.ID, DeviceID: device.ID}

	// A throwaway pool onto the same database, never the shared one Start()
	// hands every other test in this binary -- closing that would take every
	// concurrently running test down with it.
	unreachable, err := store.Open(context.Background(), store.Config{
		AppURL: env.AppURL, SystemURL: env.SystemURL, MaxConns: storetest.TestPoolCap(),
	})
	if err != nil {
		t.Fatalf("open throwaway pool: %v", err)
	}
	svc := ingest.New(unreachable, func() time.Time { return time.Now().UTC() }, metrics.New())

	// Prove it works before proving it fails: a service wired wrong would
	// otherwise "pass" this test by erroring for the wrong reason.
	id := newEventID()
	ack, err := svc.Ingest(context.Background(), dev, protocol.EventBatch{Events: []protocol.Event{{
		Schema: protocol.Schema, EventID: id, OccurredAt: time.Now().UTC(),
		Channel: "usb", Operation: "file_copy",
		Actor:       protocol.Actor{User: "samiran@bank.example", Process: "explorer.exe"},
		Object:      protocol.Object{Path: `C:\Users\samiran\Documents\file.txt`, Size: 100, SHA256: "9f2b"},
		Destination: protocol.Destination{Kind: "removable", Serial: "4C530001", Volume: "E:"},
		Verdict:     protocol.VerdictSummary{Action: "allow", Enforced: false},
		Agent:       protocol.AgentInfo{Version: "1.0.0", Mode: "enforce"},
	}}})
	if err != nil || len(ack.Accepted) != 1 {
		t.Fatalf("sanity check before the outage: ack=%+v err=%v", ack, err)
	}

	unreachable.Close()

	downID := newEventID()
	ack, err = svc.Ingest(context.Background(), dev, protocol.EventBatch{Events: []protocol.Event{{
		Schema: protocol.Schema, EventID: downID, OccurredAt: time.Now().UTC(),
		Channel: "usb", Operation: "file_copy",
		Actor:       protocol.Actor{User: "samiran@bank.example", Process: "explorer.exe"},
		Object:      protocol.Object{Path: `C:\Users\samiran\Documents\file2.txt`, Size: 100, SHA256: "9f2c"},
		Destination: protocol.Destination{Kind: "removable", Serial: "4C530001", Volume: "E:"},
		Verdict:     protocol.VerdictSummary{Action: "allow", Enforced: false},
		Agent:       protocol.AgentInfo{Version: "1.0.0", Mode: "enforce"},
	}}})
	if err == nil {
		t.Fatal("ingest against a closed pool returned no error; a spooled agent would believe it had delivered")
	}
	if len(ack.Accepted) != 0 {
		t.Fatalf("event acknowledged despite the store never confirming it: %v", ack.Accepted)
	}

	// The event the outage swallowed must still be genuinely missing -- not
	// half-written -- once the database is reachable again, confirmed through
	// the shared pool every other test in this binary already trusts.
	events, err := env.DB.ListEvents(context.Background(), tenant.ID, store.EventFilter{Limit: 10})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	for _, e := range events {
		if e.EventID == downID {
			t.Fatalf("event %s was stored despite the outage the service reported", downID)
		}
	}
}

// TestEventsRecordTheBundleVersionThatDecidedThem: the rollout's impact gate
// compares versions, so each event says which one judged it. An agent that
// reports a version is believed; an older agent that does not is credited
// with the version its device last reported holding; and the incident an
// event opens remembers the version that opened it.
func TestEventsRecordTheBundleVersionThatDecidedThem(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.env.AdminConn(t)

	stored := func(eventID string) (events, incident *int64) {
		t.Helper()
		if err := admin.QueryRow(ctx, `
			select e.bundle_version,
			       (select i.opened_bundle_version from incidents i
			        where i.tenant_id = e.tenant_id order by i.created_at desc limit 1)
			from events e where e.tenant_id = $1 and e.event_id = $2`,
			h.tenant.ID, eventID).Scan(&events, &incident); err != nil {
			t.Fatalf("read event %s: %v", eventID, err)
		}
		return events, incident
	}

	// Nothing known: no version on the agent's event, none on the device.
	unknown := h.event(newEventID())
	h.ingest(t, unknown)
	if got, _ := stored(unknown.EventID); got != nil {
		t.Errorf("bundle version with nothing known = %d, want null", *got)
	}

	// Reported by the agent.
	reported := h.event(newEventID())
	reported.Agent.BundleVersion = 7
	reported.Actor.User = "someone-else@bank.example" // a fresh incident
	h.ingest(t, reported)
	if got, inc := stored(reported.EventID); got == nil || *got != 7 || inc == nil || *inc != 7 {
		t.Errorf("reported version: event %v, incident %v, want 7 and 7", got, inc)
	}

	// An older agent says nothing; its device's last heartbeat said 9.
	if err := h.env.DB.Heartbeat(ctx, h.tenant.ID, h.device.DeviceID, h.now, 9, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	legacy := h.event(newEventID())
	legacy.Actor.User = "third@bank.example"
	h.ingest(t, legacy)
	if got, _ := stored(legacy.EventID); got == nil || *got != 9 {
		t.Errorf("fallback version = %v, want 9 from the device", got)
	}
}
