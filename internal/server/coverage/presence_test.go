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
			EnrolledAt: now.Add(-48 * time.Hour), HeartbeatSeconds: 180, AnnouncesDeparture: true}
	}

	// Three beats of 3 minutes plus a minute's grace is ten minutes.
	if g := gapOf(device(9 * time.Minute)); g != nil {
		t.Fatalf("within three beats: %+v", g)
	}
	if g := gapOf(device(11 * time.Minute)); g == nil || g.Severity != "warning" {
		t.Fatalf("no goodbye, 11 minutes: %+v", g)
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

	// The agent's own interval counts: a 10-minute beat is not missed at 11.
	d = device(11 * time.Minute)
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
