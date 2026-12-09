package coverage

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestUnsupportedAgentGap(t *testing.T) {
	now := time.Now()
	seen := now.Add(-time.Minute)
	d := store.DeviceCoverage{LastSeenAt: &seen, HealthReportedAt: &seen, ExtensionOK: true,
		EnrolledAt: now.Add(-48 * time.Hour), AgentVersion: "1.2.0"}
	has := func(d store.DeviceCoverage, opt Options) *Gap {
		for _, g := range Derive(d, now, opt) {
			if g.Kind == GapUnsupportedAgent {
				return &g
			}
		}
		return nil
	}
	if g := has(d, Options{}); g != nil {
		t.Fatalf("no minimum: %+v", g)
	}
	g := has(d, Options{MinAgentVersion: "1.3.0"})
	if g == nil || g.Severity != "critical" {
		t.Fatalf("1.2.0 under 1.3.0: %+v", g)
	}
	if g := has(d, Options{MinAgentVersion: "1.2.0"}); g != nil {
		t.Fatalf("at the minimum: %+v", g)
	}
	// An agent too old to report health is still judged on its version.
	d.HealthReportedAt = nil
	if g := has(d, Options{MinAgentVersion: "1.3.0"}); g == nil {
		t.Fatal("no health report hid the unsupported version")
	}
	// The tenant setting and the platform's combine to the newer.
	if o := OptionsFor(store.CoverageSettings{SilentHours: 24, MinAgentVersion: "1.5.0"}); o.MinAgentVersion != "1.5.0" {
		t.Fatalf("OptionsFor = %+v", o)
	}
}
