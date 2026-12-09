package ingest_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The common event envelope (PRD 50), end to end through ingest and back out
// of the store the console and the SIEM feed read.

func (h *harness) stored(t *testing.T, eventID string) store.Event {
	t.Helper()
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.EventID == eventID {
			return e
		}
	}
	t.Fatalf("event %s was not stored", eventID)
	return store.Event{}
}

// A schema-2 agent's envelope is stored as sent.
func TestIngestKeepsANewAgentsEnvelope(t *testing.T) {
	h := newHarness(t)
	ev := h.event(newEventID())
	ev.CorrelationID = "0190f5a0-0000-7000-8000-0000000000aa"
	ev.Severity = "critical"
	ev.SourceComponent = "Filewatch"
	ev.OS, ev.OSVersion = "windows", "10.0.22631"
	ev.Provenance = protocol.ProvenanceInferred
	if ack := h.ingest(t, ev); len(ack.Accepted) != 1 {
		t.Fatalf("not accepted: %+v", ack)
	}

	got := h.stored(t, ev.EventID)
	if got.EnvelopeSchema != protocol.Schema || got.CorrelationID != ev.CorrelationID ||
		got.Severity != "critical" || got.SourceComponent != "filewatch" ||
		got.OS != "windows" || got.OSVersion != "10.0.22631" || got.Provenance != "inferred" ||
		got.AgentVersion != "1.0.0" {
		t.Fatalf("envelope not stored as sent: %+v", got)
	}
	if got.CorrelatedCount != 1 {
		t.Fatalf("correlated count = %d, want 1", got.CorrelatedCount)
	}
}

// An agent older than the envelope sends none of it. The event is accepted,
// and the server fills in what it can: severity from the verdict (raised by
// the risk score), provenance observed, the OS from the device record. The
// correlation id and source stay empty rather than being invented.
func TestIngestFillsInAnOldAgentsEnvelope(t *testing.T) {
	h := newHarness(t)
	ev := h.event(newEventID())
	ev.Schema = 1
	if ack := h.ingest(t, ev); len(ack.Accepted) != 1 {
		t.Fatalf("an old agent's event was not accepted: %+v", ack)
	}
	got := h.stored(t, ev.EventID)
	if got.EnvelopeSchema != 1 || got.CorrelationID != "" || got.SourceComponent != "" || got.CorrelatedCount != 0 {
		t.Fatalf("invented envelope fields: %+v", got)
	}
	if got.Provenance != protocol.ProvenanceObserved {
		t.Errorf("provenance = %q, want observed", got.Provenance)
	}
	if got.OS != "windows" {
		t.Errorf("os = %q, want the device record's windows", got.OS)
	}
	// A block derives high; a high risk score may raise it, never lower it.
	if want := store.RaiseSeverityForRisk("high", got.RiskScore); got.Severity != want {
		t.Errorf("severity = %q, want %q (derived from the block and risk %d)", got.Severity, want, got.RiskScore)
	}
}

// An endpoint cannot claim a record was typed in by an administrator, and a
// severity or identifier that is not one is dropped rather than refusing the
// event.
func TestIngestRefusesEnvelopeClaimsAnAgentCannotMake(t *testing.T) {
	h := newHarness(t)
	ev := h.event(newEventID())
	ev.Provenance = protocol.ProvenanceAdmin
	ev.Severity = "apocalyptic"
	ev.CorrelationID = "has spaces; and quotes'"
	ev.SourceComponent = "<script>"
	ev.Verdict = protocol.VerdictSummary{Action: "log"}
	ev.Classification.Label = ""
	if ack := h.ingest(t, ev); len(ack.Accepted) != 1 {
		t.Fatalf("event refused over an envelope field: %+v", ack)
	}
	got := h.stored(t, ev.EventID)
	if got.Provenance != protocol.ProvenanceObserved {
		t.Errorf("provenance = %q: an agent's admin_entered claim was kept", got.Provenance)
	}
	if got.Severity != "low" || got.CorrelationID != "" || got.SourceComponent != "" {
		t.Errorf("bad envelope values were kept: severity %q, correlation %q, source %q",
			got.Severity, got.CorrelationID, got.SourceComponent)
	}
}

// The events of one action share a correlation id; the store counts them on
// each row and lists them together.
func TestCorrelatedEventsAreListedTogether(t *testing.T) {
	h := newHarness(t)
	const corr = "copy-0190f5a0"
	var ids []string
	for i := 0; i < 3; i++ {
		ev := h.event(newEventID())
		ev.CorrelationID = corr
		ev.Object.Path = `C:\work\file` + string(rune('a'+i)) + ".xlsx"
		ids = append(ids, ev.EventID)
		h.ingest(t, ev)
	}
	other := h.event(newEventID())
	other.CorrelationID = "another-action"
	h.ingest(t, other)

	if got := h.stored(t, ids[0]); got.CorrelatedCount != 3 {
		t.Fatalf("correlated count = %d, want 3", got.CorrelatedCount)
	}
	events, total, err := h.env.DB.EventsByCorrelation(context.Background(), h.tenant.ID, corr)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(events) != 3 {
		t.Fatalf("by correlation: %d of %d, want 3 of 3", len(events), total)
	}

	// Another tenant asking for the same id finds nothing.
	other2 := h.env.NewTenant(t, "beta-bank")
	events, total, err = h.env.DB.EventsByCorrelation(context.Background(), other2.ID, corr)
	if err != nil || total != 0 || len(events) != 0 {
		t.Fatalf("another tenant saw the action: %d events, err %v", total, err)
	}
}
