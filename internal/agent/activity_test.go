package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// A single detector hit under an allow verdict on an INTERNAL file is now an
// event: it is what a false-negative review looks for.
func TestWorthReportingAnyDetectorHit(t *testing.T) {
	r := decision.Result{Verdict: "allow", Event: protocol.Event{
		Classification: protocol.Classification{Label: "INTERNAL"},
		Matches:        []protocol.MatchSummary{{Detector: "in_mobile", Count: 1, Confidence: 0.7}},
	}}
	if !worthReporting(r) {
		t.Fatal("an allowed detector hit was dropped")
	}
	r.Excluded = true
	if worthReporting(r) {
		t.Fatal("an excluded operation was reported")
	}
}

// The activity record never carries the event's evidence or transcript.
func TestActivityOfCarriesNoContent(t *testing.T) {
	r := decision.Result{Verdict: "log", Inspected: true, Event: protocol.Event{
		EventID: "ev-1", DeviceID: "dev", OccurredAt: time.Now().UTC(), Channel: "ai_prompt",
		Operation: "paste", Actor: protocol.Actor{User: "priya", UnverifiedMailbox: "x@y"},
		Object:         protocol.Object{Path: "prompt", Size: 120},
		Classification: protocol.Classification{Label: "RESTRICTED"},
		Matches:        []protocol.MatchSummary{{Detector: "private_key", Count: 1, Confidence: 0.75}},
		Evidence:       []byte(`[{"detector":"private_key","redacted":"XXXX1234"}]`),
		Transcript:     "-----BEGIN PRIVATE KEY----- secret",
		Verdict:        protocol.VerdictSummary{Action: "log", PolicyID: "p1", PolicyVersion: 2},
		Agent:          protocol.AgentInfo{Version: "0.3.0", BundleVersion: 8, Mode: "monitor"},
	}}
	act := activityOf(r, true)
	b, _ := json.Marshal(act)
	for _, bad := range []string{"XXXX1234", "BEGIN PRIVATE KEY", "secret", "x@y"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("activity carries %q: %s", bad, b)
		}
	}
	if act.EventID != "ev-1" || act.PolicyID != "p1" || act.BundleVersion != 8 || !act.Inspected ||
		len(act.Detectors) != 1 || act.Verdict != "log" || act.ActivityID == "" {
		t.Fatalf("activity lost a field: %+v", act)
	}
	if activityOf(r, false).EventID != "" {
		t.Fatal("an unreported activity names an event")
	}
}

func TestActivityCountersCommitKeepsInFlight(t *testing.T) {
	var c activityCounters
	inc := func(p *protocol.ActivityCount) { p.Evaluated++ }
	c.add("2026-12-11", "usb", inc)
	c.add("2026-12-11", "usb", inc)
	sent := c.snapshot()
	c.add("2026-12-11", "usb", inc) // arrives while the beat is in flight
	c.commit(sent)
	left := c.snapshot()
	if len(left) != 1 || left[0].Evaluated != 1 {
		t.Fatalf("in-flight count lost or double-counted: %+v", left)
	}
	c.commit(left)
	if c.snapshot() != nil {
		t.Fatal("committed rows not cleared")
	}
}
