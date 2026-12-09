package agent

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestWorthReportingKeepsEverySensitiveLabel(t *testing.T) {
	allow := func(label string) bool {
		return worthReporting(decision.Result{
			Verdict: "allow",
			Event: protocol.Event{
				Classification: protocol.Classification{Label: label},
			},
		})
	}
	for _, label := range []string{"", "PUBLIC", "internal"} {
		if allow(label) {
			t.Fatalf("allowed %q was reported", label)
		}
	}
	for _, label := range []string{"CONFIDENTIAL", "RESTRICTED", "HIGHLY_RESTRICTED", "BANK-SECRET"} {
		if !allow(label) {
			t.Fatalf("allowed %q was dropped", label)
		}
	}
	if !worthReporting(decision.Result{Verdict: "block"}) {
		t.Fatal("a block was dropped")
	}
}

// An operation outside the monitoring scope (PRD 38) is never reported,
// whatever else the result says.
func TestAnExcludedOperationIsNeverReported(t *testing.T) {
	if worthReporting(decision.Result{Verdict: "allow", Excluded: true,
		Event: protocol.Event{Classification: protocol.Classification{Label: "RESTRICTED"}}}) {
		t.Fatal("an excluded operation was reported")
	}
}
