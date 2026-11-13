package corpus_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/corpus"
)

// Release gates from docs/DETECTION.md §3.
//
// These are floors, not targets. They sit a little below the numbers the engine
// currently reaches, so that ordinary tuning does not trip them and a real
// regression does. Raise them when the measured numbers rise; never lower one to
// make a build pass without recording why in DETECTION.md.
// The gates are deliberately not one number. Match-level precision is dragged
// around by one weak detector that no longer affects any label, and hiding
// behind a single average would let a regression in Aadhaar detection be
// cancelled out by a lucky run elsewhere.
const (
	// maxFalseAlarmRate — the share of ordinary working files classified above
	// INTERNAL. The unit an admin experiences is documents, not matches: a file
	// with nine spurious matches that stays INTERNAL costs nobody anything, and
	// one file in ten being labelled sensitive is a product nobody leaves
	// switched on. Measured at 0%.
	maxFalseAlarmRate = 0.10

	// minLabelAccuracy — classification drives policy, so a document landing on
	// the wrong label is a policy applied to the wrong thing. Measured at 100%.
	minLabelAccuracy = 0.96

	// minOverallRecall — of everything that was there, how much was found.
	// Measured at 100%, and a miss is the failure this product exists to
	// prevent, so the gate sits close.
	minOverallRecall = 0.98

	// minOverallPrecision is a floor, not a target. Measured at 98%; the
	// remaining three false positives in the whole corpus are two Verhoeff
	// collisions and a password in a connection URL, both explained in
	// DETECTION.md §3.
	minOverallPrecision = 0.95

	// minValidatedPrecision applies to the detectors that carry a real
	// validator. These have something better than a shape to go on and should
	// be near-perfect; a drop here is a bug, not a tuning question.
	//
	// The floor is set by Aadhaar at 89%, which is arithmetic rather than a
	// defect: Verhoeff accepts one twelve-digit string in ten, so a file of
	// transaction references will always yield a couple.
	minValidatedPrecision = 0.88

	// minShapeOnlyPrecision applies to the detectors with no validator worth
	// the name, which survive on context and co-occurrence alone. All three
	// measure 100%, and they are the ones a regression would show up in first.
	minShapeOnlyPrecision = 0.95
)

// shapeOnlyDetectors have nothing but their shape and the company they keep.
var shapeOnlyDetectors = []string{"in_mobile", "in_bank_account", "email"}

// validatedDetectors are the ones held to minValidatedPrecision.
var validatedDetectors = []string{
	"aadhaar", "gstin", "payment_card", "pan", "ifsc", "upi_vpa",
	"aws_access_key", "private_key",
}

// TestDetectionAccuracy is the release gate.
//
// Run it verbosely to see the table:
//
//	go test -v -run TestDetectionAccuracy ./internal/detection/corpus/
//
// or `make accuracy`, which prints the same report through dssonectl.
func TestDetectionAccuracy(t *testing.T) {
	report := corpus.Build().Score(detection.Default(), detection.DefaultOptions())
	t.Log("\n" + report.String())

	overall := report.Overall()

	if p := overall.Precision(); p < minOverallPrecision {
		t.Errorf("precision %.1f%% is below the %.1f%% gate: the console is reporting things that are not there",
			p*100, minOverallPrecision*100)
	}
	if r := overall.Recall(); r < minOverallRecall {
		t.Errorf("recall %.1f%% is below the %.1f%% gate: sensitive data is leaving unnoticed",
			r*100, minOverallRecall*100)
	}
	if far := report.FalseAlarmRate(); far > maxFalseAlarmRate {
		t.Errorf("%.1f%% of ordinary files raise an alert, above the %.1f%% gate",
			far*100, maxFalseAlarmRate*100)
	}
	if a := report.LabelAccuracy(); a < minLabelAccuracy {
		t.Errorf("classification accuracy %.1f%% is below the %.1f%% gate",
			a*100, minLabelAccuracy*100)
	}

	for _, group := range []struct {
		name      string
		detectors []string
		floor     float64
	}{
		{"validated", validatedDetectors, minValidatedPrecision},
		{"shape-only", shapeOnlyDetectors, minShapeOnlyPrecision},
	} {
		for _, id := range group.detectors {
			m, ok := report.ByDetector[id]
			if !ok {
				t.Errorf("detector %q produced no results at all; is it still registered, "+
					"and does the corpus still exercise it?", id)
				continue
			}
			if p := m.Precision(); p < group.floor {
				t.Errorf("%s precision %.1f%% is below the %.1f%% gate for %s detectors (%d false positives)",
					id, p*100, group.floor*100, group.name, m.FP)
			}
		}
	}
}

// TestCorpusFailuresAreExplained prints every document whose result does not
// match its ground truth.
//
// Reported separately from the gates and not itself a failure: some mismatches
// are known residue that the gates already price in, and turning each one into
// a red build would mean either fixing something unfixable or writing the
// residue into the ground truth, which is how a corpus starts lying.
func TestCorpusFailuresAreExplained(t *testing.T) {
	report := corpus.Build().Score(detection.Default(), detection.DefaultOptions())
	failures := report.Failures()
	if len(failures) == 0 {
		return
	}
	t.Logf("%d document(s) differ from ground truth:", len(failures))
	for _, failure := range failures {
		t.Logf("  %s", failure)
	}
}

// TestNoSensitiveDocumentIsMissedEntirely is the gate that matters most and is
// stated separately because an aggregate can hide it. A document scoring badly
// is a tuning problem; a restricted document that comes out INTERNAL is invisible
// to every policy in the tenant, which is the product failing at the only job it
// has.
func TestNoSensitiveDocumentIsMissedEntirely(t *testing.T) {
	report := corpus.Build().Score(detection.Default(), detection.DefaultOptions())

	for _, res := range report.Results {
		if res.Document.Kind == corpus.Positive && !res.Alerted {
			t.Errorf("%s was classified %s, so no label-based policy would ever see it — %s",
				res.Document.Name, res.GotLabel.Name, res.Document.Note)
		}
	}
}

// TestAccuracyHoldsAtAStricterThreshold. Policies may set their own minimum
// confidence, and the tuned default is not the only setting the engine ships
// into. Recall is allowed to fall here; precision is not.
func TestAccuracyHoldsAtAStricterThreshold(t *testing.T) {
	opt := detection.DefaultOptions()
	opt.MinConfidence = 0.7

	report := corpus.Build().Score(detection.Default(), opt)
	t.Log("\n" + report.String())

	if p := report.Overall().Precision(); p < minOverallPrecision {
		t.Errorf("precision %.1f%% at min-confidence 0.70 is below the %.1f%% gate",
			p*100, minOverallPrecision*100)
	}
	if far := report.FalseAlarmRate(); far > maxFalseAlarmRate {
		t.Errorf("%.1f%% of ordinary files still alert at min-confidence 0.70", far*100)
	}
}
