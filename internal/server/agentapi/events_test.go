package agentapi_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/maintenance"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func usbEvent(id string) protocol.Event {
	return protocol.Event{
		Schema:         protocol.Schema,
		EventID:        id,
		OccurredAt:     time.Now().UTC(),
		Channel:        "usb",
		Operation:      "file_copy",
		Actor:          protocol.Actor{User: "samiran@bank.example", Process: "explorer.exe"},
		Object:         protocol.Object{Path: `C:\Data\Customers.xlsx`, Size: 1024},
		Destination:    protocol.Destination{Kind: "removable", Volume: "E:"},
		Classification: protocol.Classification{Label: "RESTRICTED", Confidence: 0.94},
		Matches:        []protocol.MatchSummary{{Detector: "aadhaar", Count: 412, Confidence: 0.95}},
		Verdict:        protocol.VerdictSummary{Action: "block", Enforced: true},
		Agent:          protocol.AgentInfo{Version: "1.0.0", Mode: "enforce"},
	}
}

func (f *fixture) sendEvents(t *testing.T, cert tls.Certificate, events ...protocol.Event) (*http.Response, protocol.BatchAck) {
	t.Helper()

	resp, body := f.post(t, f.client(cert), "/api/agent/v1/events",
		protocol.EventBatch{Events: events})

	var ack protocol.BatchAck
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &ack); err != nil {
			t.Fatalf("decode ack: %v (body %s)", err, body)
		}
	}
	return resp, ack
}

func TestEventsRequireAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/events",
		protocol.EventBatch{Events: []protocol.Event{usbEvent(uuid.NewString())}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

func TestAgentUploadsEventsOverMTLS(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	id := uuid.NewString()
	resp, ack := f.sendEvents(t, cert, usbEvent(id))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if len(ack.Accepted) != 1 || ack.Accepted[0] != id {
		t.Fatalf("accepted = %v, want [%s]", ack.Accepted, id)
	}

	events, err := f.env.DB.ListEvents(t.Context(), f.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("stored %d events, want 1", len(events))
	}
	// The event is attributed to the certificate's device, which the agent
	// never had to assert.
	if events[0].DeviceID.String() != enrolled.DeviceID {
		t.Errorf("event attributed to %v, want the enrolled device %s",
			events[0].DeviceID, enrolled.DeviceID)
	}
	if events[0].IncidentID == nil {
		t.Error("a blocked event did not create an incident")
	}
}

// TestResendingABatchIsSafe: an agent that does not receive an acknowledgement
// resends. It must be able to do that without inflating anything.
func TestResendingABatchIsSafe(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	batch := []protocol.Event{usbEvent(uuid.NewString()), usbEvent(uuid.NewString())}

	_, first := f.sendEvents(t, cert, batch...)
	_, second := f.sendEvents(t, cert, batch...)

	if len(first.Accepted) != 2 {
		t.Fatalf("first send accepted %d of 2", len(first.Accepted))
	}
	if len(second.Accepted) != 0 || len(second.Duplicate) != 2 {
		t.Errorf("resend: accepted %v, duplicate %v — want all duplicates",
			second.Accepted, second.Duplicate)
	}

	incidents, err := f.env.DB.ListIncidents(t.Context(), f.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 || incidents[0].EventCount != 2 {
		t.Errorf("incident count/event count = %d/%v, want 1 incident with 2 events",
			len(incidents), incidents)
	}
}

func TestOversizedBatchIsRefused(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	events := make([]protocol.Event, 300)
	for i := range events {
		events[i] = usbEvent(uuid.NewString())
	}

	resp, _ := f.sendEvents(t, cert, events...)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", resp.StatusCode)
	}
}

func TestEmptyBatchIsRefused(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, _ := f.sendEvents(t, cert)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// TestIngestRateLimitReturns429WithRetryAfter: the store and ingest layers
// already prove the throttle itself; this is the one hop neither of them
// covers, that a refused batch reaches the agent as a 429 it can back off
// on, not a 500 it has to guess about.
func TestIngestRateLimitReturns429WithRetryAfter(t *testing.T) {
	f := newFixture(t)
	f.events.SetIngestRateLimit(37*time.Second, 1)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	first, ack := f.sendEvents(t, cert, usbEvent(uuid.NewString()))
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first batch (1 of 1): status = %d", first.StatusCode)
	}
	if len(ack.Accepted) != 1 {
		t.Fatalf("first batch accepted = %v, want 1", ack.Accepted)
	}

	second, ack2 := f.sendEvents(t, cert, usbEvent(uuid.NewString()))
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second batch (over budget): status = %d, want 429", second.StatusCode)
	}
	if len(ack2.Accepted) != 0 || len(ack2.Duplicate) != 0 || len(ack2.Rejected) != 0 {
		t.Errorf("a 429 response body should be empty, got %+v", ack2)
	}
	if got := second.Header.Get("Retry-After"); got != "37" {
		t.Errorf("Retry-After = %q, want 37 (the configured window in seconds)", got)
	}
}

// TestIngestBackpressureReturns200WithRetryAfter is the 429 test's sibling for
// the soft threshold: a batch that crosses it but stays under the hard cap is
// stored in full and answered 200, with a Retry-After hint so the agent paces
// its spool without dropping anything. The distinction from the 429 path is
// the point -- there the batch is refused and stays spooled; here it is kept
// and acknowledged, and only the next poll is slowed.
func TestIngestBackpressureReturns200WithRetryAfter(t *testing.T) {
	f := newFixture(t)
	// Window 41s, hard cap 10 -> soft threshold derives at 8. One event per
	// batch keeps the arithmetic obvious.
	f.events.SetIngestRateLimit(41*time.Second, 10)
	f.events.SetIngestQuota(10, 0)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	// Eight batches of one -> running total 8, at the soft threshold, still
	// no backpressure (the signal is for crossing it, i.e. total > soft).
	for i := 0; i < 8; i++ {
		resp, ack := f.sendEvents(t, cert, usbEvent(uuid.NewString()))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("batch %d: status = %d, want 200", i+1, resp.StatusCode)
		}
		if len(ack.Accepted) != 1 {
			t.Fatalf("batch %d accepted = %v, want 1", i+1, ack.Accepted)
		}
		if got := resp.Header.Get("Retry-After"); got != "" {
			t.Fatalf("batch %d (total %d, at or under soft) carried Retry-After %q, want none", i+1, i+1, got)
		}
	}

	// Ninth batch -> running total 9, over the soft threshold (8) and under
	// the hard cap (10): accepted 200, but with the slow-down hint.
	resp, ack := f.sendEvents(t, cert, usbEvent(uuid.NewString()))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backpressure batch: status = %d, want 200", resp.StatusCode)
	}
	if len(ack.Accepted) != 1 {
		t.Fatalf("backpressure batch accepted = %v, want 1 -- it must be stored in full", ack.Accepted)
	}
	if got := resp.Header.Get("Retry-After"); got != "41" {
		t.Errorf("Retry-After = %q, want 41 (the configured window in seconds)", got)
	}
}

// TestOneAgentCannotWriteAnothersHistory: two tenants, two agents. Events land
// against the certificate that carried them and nowhere else.
func TestOneAgentCannotWriteAnothersHistory(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(ctx, store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}, "tests@example.invalid")
	if err != nil {
		t.Fatal(err)
	}

	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, _ := f.enroll(t, tokenB, "MACHINE-B")
	f.server.RefreshCAPool()

	// Tenant B's agent claims to be tenant A's device.
	forged := usbEvent(uuid.NewString())
	forged.DeviceID = enrolledA.DeviceID

	_, ack := f.sendEvents(t, certB, forged)
	if len(ack.Accepted) != 0 {
		t.Error("an agent wrote an event attributed to another tenant's device")
	}

	// And tenant A's own event lands only in tenant A.
	_, ackA := f.sendEvents(t, certA, usbEvent(uuid.NewString()))
	if len(ackA.Accepted) != 1 {
		t.Fatalf("tenant A's event was not accepted: %+v", ackA)
	}

	eventsB, err := f.env.DB.ListEvents(ctx, tenantB.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(eventsB) != 0 {
		t.Errorf("tenant B has %d events, want 0", len(eventsB))
	}
}

// A laptop that was off the network sends what it queued when it comes back, and
// a device is never retired by being switched off, so the oldest event in that
// delivery can be a long way back. Ingest used to refuse anything over 30 days old
// and the agent drops what the server refuses, so a laptop dark for six weeks
// lost its oldest events -- block evidence included. They are now kept to the
// longest default retention, and stored in a partition that exists for them.
func TestEventsFromALaptopDarkForMonthsAreStored(t *testing.T) {
	f := newFixture(t)
	// What the server does at startup and hourly, which the fixture does not run.
	if _, err := f.env.DB.EnsurePastEventPartitions(context.Background(), maintenance.EventPartitionMonthsBehind); err != nil {
		t.Fatalf("ensure past partitions: %v", err)
	}
	cert, _ := f.enroll(t, f.newToken(t, 1), "LAPTOP-1")

	for _, age := range []time.Duration{45 * 24 * time.Hour, 200 * 24 * time.Hour, 390 * 24 * time.Hour} {
		ev := usbEvent(uuid.NewString())
		ev.OccurredAt = time.Now().UTC().Add(-age)
		resp, ack := f.sendEvents(t, cert, ev)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("age %s: status %d", age, resp.StatusCode)
		}
		if len(ack.Accepted) != 1 {
			t.Errorf("an event %s old was not accepted: accepted=%v rejected=%v", age, ack.Accepted, ack.Rejected)
		}
	}

	// Past the longest retention, an event is a broken clock: stored it would be
	// swept at once.
	old := usbEvent(uuid.NewString())
	old.OccurredAt = time.Now().UTC().Add(-420 * 24 * time.Hour)
	if _, ack := f.sendEvents(t, cert, old); len(ack.Rejected) != 1 {
		t.Errorf("an event 420 days old was not rejected: accepted=%v rejected=%v", ack.Accepted, ack.Rejected)
	}
}
