package risk_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/risk"
)

// A connected EDR's opinion of the device raises the score, by a factor
// the analyst can read, and never on its own makes an event critical.
func TestEDRDeviceRiskIsAFactor(t *testing.T) {
	base := risk.Input{Label: "CONFIDENTIAL", Channel: "usb", Destination: "removable", Verdict: "block"}
	plain := risk.Score(base)

	withHigh := base
	withHigh.EDRRisk, withHigh.EDRVendor = "high", "CrowdStrike Falcon"
	high := risk.Score(withHigh)
	if high.Score != min(plain.Score+10, 100) {
		t.Errorf("high EDR risk: %d, want %d", high.Score, plain.Score+10)
	}
	found := false
	for _, f := range high.Factors {
		if f.Name == "edr_device_risk" {
			found = true
			if !strings.Contains(f.Reason, "CrowdStrike Falcon") {
				t.Errorf("reason %q does not name the EDR", f.Reason)
			}
		}
	}
	if !found {
		t.Error("no edr_device_risk factor")
	}

	low := base
	low.EDRRisk = "low"
	if risk.Score(low).Score != plain.Score {
		t.Error("low EDR risk changed the score")
	}

	quiet := risk.Input{Channel: "clipboard", EDRRisk: "critical", EDRVendor: "SentinelOne"}
	if b := risk.Score(quiet).Band; b == risk.Critical {
		t.Error("an EDR rating alone made an event critical")
	}
}
