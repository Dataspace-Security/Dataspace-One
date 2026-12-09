package coverage

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// TestMissedCheckinsTellsAKilledAgentFromAClosedLaptop: three missed beats on
// a machine that would have said goodbye are a gap within minutes; a goodbye
// for sleep or shutdown, or a machine that may sleep unannounced, is not.
func TestMissedCheckinsTellsAKilledAgentFromAClosedLaptop(t *testing.T) {
	now := time.Now()
	gapOf := func(d store.DeviceCoverage) *Gap {
		for _, g := range Derive(d, now, Options{}) {
			if g.Kind == GapMissedCheckins {
				return &g
			}
		}
		return nil
	}
	device := func(quiet time.Duration) store.DeviceCoverage {
		seen := now.Add(-quiet)
		return store.DeviceCoverage{LastSeenAt: &seen, HealthReportedAt: &seen, ExtensionOK: true,
			EnrolledAt: now.Add(-48 * time.Hour), HeartbeatSeconds: 300, AnnouncesDeparture: true}
	}

	// Three beats of 5 minutes, 20% for the agent's jitter on each, and a
	// minute's grace is nineteen minutes (PRD Part I: alert after three
	// missed heartbeats).
	if g := gapOf(device(18 * time.Minute)); g != nil {
		t.Fatalf("within three jittered beats: %+v", g)
	}
	if g := gapOf(device(20 * time.Minute)); g == nil || g.Severity != "warning" {
		t.Fatalf("no goodbye, 20 minutes: %+v", g)
	}
	// An agent with no interval on record is held to the 5-minute default.
	d0 := device(20 * time.Minute)
	d0.HeartbeatSeconds = 0
	if g := gapOf(d0); g == nil {
		t.Fatal("default interval, 20 minutes: no gap")
	}

	for _, reason := range []string{"sleep", "shutdown"} {
		d := device(8 * time.Hour)
		d.DepartureReason = reason
		if g := gapOf(d); g != nil {
			t.Fatalf("said %q: %+v", reason, g)
		}
	}

	// A Mac or a Linux laptop goes quiet without warning: the silent
	// threshold covers it, not this gap.
	d := device(time.Hour)
	d.AnnouncesDeparture = false
	if g := gapOf(d); g != nil {
		t.Fatalf("machine that may sleep unannounced: %+v", g)
	}

	// "Stopped" is news on any machine.
	d.DepartureReason = "stopped"
	if g := gapOf(d); g == nil || g.Severity != "critical" {
		t.Fatalf("agent stopped: %+v", g)
	}

	// The agent's own interval counts: a 10-minute beat is not missed at 20.
	d = device(20 * time.Minute)
	d.HeartbeatSeconds = 600
	if g := gapOf(d); g != nil {
		t.Fatalf("slow beat: %+v", g)
	}

	// Past the silent threshold only the silence is reported.
	d = device(30 * time.Hour)
	gaps := Derive(d, now, Options{})
	if len(gaps) != 1 || gaps[0].Kind != GapSilent {
		t.Fatalf("silent device: %+v", gaps)
	}
}

// The PRD's p95 target: over 100 ms is shown (info, never alerted), over
// 500 ms is a warning; too few samples say nothing.
func TestSlowDecisionsFollowsTheTarget(t *testing.T) {
	now := time.Now()
	seen := now.Add(-time.Minute)
	base := store.DeviceCoverage{LastSeenAt: &seen, HealthReportedAt: &seen, ExtensionOK: true,
		EnrolledAt: now.Add(-time.Hour), DecisionSamples: 200}
	gapOf := func(d store.DeviceCoverage) *Gap {
		for _, g := range Derive(d, now, Options{}) {
			if g.Kind == GapSlowDecisions {
				return &g
			}
		}
		return nil
	}
	d := base
	d.DecisionP95Ms = 40
	if g := gapOf(d); g != nil {
		t.Fatalf("40 ms: %+v", g)
	}
	d.DecisionP95Ms = 180
	if g := gapOf(d); g == nil || g.Severity != SeverityInfo || len(Actionable([]Gap{*g})) != 0 {
		t.Fatalf("180 ms: %+v", g)
	}
	d.DecisionP95Ms = 900
	if g := gapOf(d); g == nil || g.Severity != "warning" {
		t.Fatalf("900 ms: %+v", g)
	}
	d.DecisionSamples = 10
	if g := gapOf(d); g != nil {
		t.Fatalf("10 samples: %+v", g)
	}
}
