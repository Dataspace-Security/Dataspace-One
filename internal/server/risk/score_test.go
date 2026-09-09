package risk_test

import (
	"testing"

	"github.com/dataspace-security/dlp/internal/server/risk"
)

// The scoring model is a product decision as much as a technical one, so these
// tests read as assertions about what the product means by "high risk".

func TestRestrictedDataToUSBIsHigh(t *testing.T) {
	// The worked example from the product spec: restricted data, removable
	// media, external destination.
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block",
	})

	if got.Band != risk.High && got.Band != risk.Critical {
		t.Errorf("band = %s (score %d), want high or critical", got.Band, got.Score)
	}
	if got.Score < 61 {
		t.Errorf("score = %d, want at least 61", got.Score)
	}
}

// TestOnePolicyMatchIsNotCritical: CRITICAL has to mean something is actively
// going wrong. If a single ordinary match reaches the top band, the top band
// stops being a signal and the queue stops being triaged.
func TestOnePolicyMatchIsNotCritical(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", EventCount: 1,
	})
	if got.Band == risk.Critical {
		t.Errorf("a single event scored %d (critical); the top band should need volume or aggravation", got.Score)
	}
}

func TestVolumeEscalates(t *testing.T) {
	base := risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block"}

	one := risk.Score(base)
	base.EventCount = 500
	many := risk.Score(base)

	if many.Score <= one.Score {
		t.Errorf("500 events scored %d, not above a single event's %d", many.Score, one.Score)
	}
	if many.Band != risk.Critical {
		t.Errorf("band = %s, want critical for 500 restricted files to removable media", many.Band)
	}
}

func TestPublicDataOverALowRiskChannelIsLow(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "PUBLIC", Channel: "clipboard", Destination: "internal", Verdict: "log",
	})
	if got.Band != risk.Low {
		t.Errorf("band = %s (score %d), want low", got.Band, got.Score)
	}
}

func TestScoreIsCapped(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable", Verdict: "block",
		EventCount: 100000, PrivilegedUser: true, OffHours: true,
	})
	if got.Score > 100 {
		t.Errorf("score = %d, want at most 100", got.Score)
	}
	if got.Band != risk.Critical {
		t.Errorf("band = %s, want critical", got.Band)
	}
}

// TestFactorsExplainTheScore: an analyst must be able to see why. A number with
// no derivation is a number nobody acts on.
func TestFactorsExplainTheScore(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "RESTRICTED", Channel: "usb", Destination: "removable",
		Verdict: "block", EventCount: 30, PrivilegedUser: true,
	})

	if len(got.Factors) == 0 {
		t.Fatal("no factors returned")
	}

	sum := 0
	names := map[string]bool{}
	for _, f := range got.Factors {
		sum += f.Points
		if f.Reason == "" {
			t.Errorf("factor %q has no reason", f.Name)
		}
		names[f.Name] = true
	}
	// Sum may exceed the capped score, but never fall short of it.
	if sum < got.Score {
		t.Errorf("factors total %d but the score is %d", sum, got.Score)
	}

	for _, want := range []string{"data_sensitivity", "channel", "destination", "privileged_user", "volume"} {
		if !names[want] {
			t.Errorf("no %q factor in the breakdown", want)
		}
	}

	// Highest contribution first, so the console leads with the reason that
	// matters most.
	for i := 1; i < len(got.Factors); i++ {
		if got.Factors[i-1].Points < got.Factors[i].Points {
			t.Error("factors are not ordered by contribution")
			break
		}
	}
}

func TestUnknownValuesContributeNothing(t *testing.T) {
	got := risk.Score(risk.Input{
		Label: "SOMETHING-ELSE", Channel: "carrier-pigeon", Destination: "elsewhere",
	})
	if got.Score != 0 {
		t.Errorf("score = %d, want 0 for values the model does not recognise", got.Score)
	}
}

func TestBandBoundaries(t *testing.T) {
	cases := map[int]risk.Band{
		0: risk.Low, 30: risk.Low,
		31: risk.Medium, 60: risk.Medium,
		61: risk.High, 80: risk.High,
		81: risk.Critical, 100: risk.Critical,
	}
	for score, want := range cases {
		if got := risk.BandOf(score); got != want {
			t.Errorf("BandOf(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestCaseIsNotSignificant(t *testing.T) {
	lower := risk.Score(risk.Input{Label: "restricted", Channel: "USB", Destination: "Removable"})
	upper := risk.Score(risk.Input{Label: "RESTRICTED", Channel: "usb", Destination: "removable"})

	if lower.Score != upper.Score {
		t.Errorf("case changed the score: %d vs %d", lower.Score, upper.Score)
	}
}
