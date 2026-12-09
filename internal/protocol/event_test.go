package protocol

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The envelope fields survive a trip through JSON unchanged, under the names
// the protocol document gives them.
func TestEventEnvelopeRoundTrip(t *testing.T) {
	in := Event{
		Schema:          Schema,
		EventID:         "0190f5a0-0000-7000-8000-000000000001",
		DeviceID:        "dev",
		OccurredAt:      time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Channel:         "usb",
		Operation:       "copy",
		CorrelationID:   "0190f5a0-0000-7000-8000-0000000000aa",
		Severity:        "high",
		SourceComponent: "filewatch",
		OS:              "windows",
		OSVersion:       "10.0.22631",
		Provenance:      ProvenanceInferred,
		Verdict:         VerdictSummary{Action: "block", PolicyVersion: 3},
		Agent:           AgentInfo{Version: "1.2.3"},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"correlation_id"`, `"severity"`, `"source_component"`,
		`"os":"windows"`, `"os_version"`, `"provenance":"inferred"`, `"schema":2`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("wire form lacks %s: %s", key, raw)
		}
	}
	var out Event
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip changed the event:\n in %+v\nout %+v", in, out)
	}
}

// An event from a schema-1 agent has none of the envelope fields, and
// decoding it leaves them empty rather than failing: old agents keep working.
func TestEventSchemaOneDecodes(t *testing.T) {
	old := `{"schema":1,"event_id":"e1","device_id":"d","occurred_at":"2026-12-09T10:00:00Z",
	         "channel":"usb","operation":"copy","actor":{"user":"a"},"object":{"path":"x","size":1},
	         "classification":{"label":"","confidence":0},"verdict":{"action":"log","enforced":false},
	         "agent":{"version":"0.9","bundle_version":1,"mode":"monitor"}}`
	var ev Event
	if err := json.Unmarshal([]byte(old), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Schema != 1 || ev.CorrelationID != "" || ev.Severity != "" || ev.SourceComponent != "" ||
		ev.OS != "" || ev.OSVersion != "" || ev.Provenance != "" {
		t.Fatalf("schema-1 event decoded with envelope fields: %+v", ev)
	}
	// And the empty fields stay off the wire when re-encoded, so a newer
	// agent's spool of old events does not grow.
	raw, _ := json.Marshal(ev)
	for _, key := range []string{"correlation_id", "source_component", "provenance", `"os"`} {
		if strings.Contains(string(raw), key) {
			t.Errorf("empty %s was encoded: %s", key, raw)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityRank("low") >= SeverityRank("critical") || SeverityRank("nonsense") != -1 {
		t.Fatal("severity ranks out of order")
	}
}
